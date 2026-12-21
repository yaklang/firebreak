package engine

import (
	"io"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/firebreak/firetpl"
)

const (
	DefaultMaxBodyMemoryBytes int64 = 64 << 20 // 64 MiB aggregate concurrent inspection body cap
	DefaultBodyReadTimeout          = 15 * time.Second

	damperShardCount        = 32
	maxDamperEntriesPerShrd = 256
	damperWindow            = 10 * time.Second
	damperFullEvidenceHits  = 4
)

// bodyMemoryBudget caps aggregate RAM pinned by in-flight HTTP request body
// buffers across concurrent workers so large simultaneous POST/upload floods
// cannot cause OOM spikes.
type bodyMemoryBudget struct {
	limit    int64
	inUse    atomic.Int64
	rejected atomic.Uint64
}

func newBodyMemoryBudget(limit int64) *bodyMemoryBudget {
	if limit < 0 {
		return nil
	}
	if limit == 0 {
		limit = DefaultMaxBodyMemoryBytes
	}
	return &bodyMemoryBudget{limit: limit}
}

type bodyReservation struct {
	budget *bodyMemoryBudget
	mu     sync.Mutex
	held   int64
}

func (r *bodyReservation) shrink(actual int64) {
	if r == nil || r.budget == nil || actual < 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held > actual {
		diff := r.held - actual
		r.held = actual
		r.budget.inUse.Add(-diff)
	}
}

func (r *bodyReservation) release() {
	if r == nil || r.budget == nil {
		return
	}
	r.mu.Lock()
	held := r.held
	r.held = 0
	r.mu.Unlock()
	if held > 0 {
		r.budget.inUse.Add(-held)
	}
}

func (b *bodyMemoryBudget) tryAcquire(n int64) (*bodyReservation, bool) {
	if b == nil || n <= 0 {
		return &bodyReservation{}, true
	}
	for {
		cur := b.inUse.Load()
		next := cur + n
		// Always allow a single request up to limit when quiescent, and reject if aggregate exceeds limit.
		if next > b.limit {
			b.rejected.Add(1)
			return nil, false
		}
		if b.inUse.CompareAndSwap(cur, next) {
			return &bodyReservation{budget: b, held: n}, true
		}
	}
}

// Reserve before any read that can allocate body memory, including reads for
// size validation on detection exceptions. Lengthless and compressed bodies
// reserve the bounded buffer growth as well as the retained bytes.
func requestBodyReservation(contentLength int64, peekLimit int, compressed bool) int64 {
	if peekLimit > 0 {
		var allowance int64
		if contentLength > 0 && contentLength <= 32<<10 && contentLength < int64(peekLimit) {
			allowance = 2 * (contentLength + 1)
		} else {
			allowance = int64(firetpl.DefaultMaxRequestPeek + peekLimit + 2)
		}
		if compressed {
			allowance += 4 * int64(peekLimit+1)
		}
		return allowance
	}
	allowance := int64(4 * (MaxBody + 1))
	if contentLength > 0 && contentLength <= MaxBody {
		allowance = contentLength + 1
	}
	if compressed {
		allowance += 4 * (MaxBody + 1)
	}
	return allowance
}

type reservedRequestBody struct {
	io.ReadCloser
	release func()
}

func (b *reservedRequestBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// ReleaseRequestBodyBudget is the fallback for callers that complete a request
// without handing its buffered body to a transport.
func ReleaseRequestBodyBudget(r *http.Request) {
	if b, ok := r.Body.(*reservedRequestBody); ok {
		b.release()
	}
}

// memoryPressureMonitor samples runtime heap usage at most every 500ms with
// hysteresis so observation cloning & bloated forensics back off cleanly under pressure.
type memoryPressureMonitor struct {
	softLimit      int64
	lastSampleNano atomic.Int64
	pressured      atomic.Bool
}

func newMemoryPressureMonitor(softLimitBytes int64) *memoryPressureMonitor {
	if softLimitBytes <= 0 {
		return nil
	}
	return &memoryPressureMonitor{softLimit: softLimitBytes}
}

func (m *memoryPressureMonitor) underPressure(nowNano int64) bool {
	if m == nil || m.softLimit <= 0 {
		return false
	}
	last := m.lastSampleNano.Load()
	if nowNano-last >= int64(500*time.Millisecond) && m.lastSampleNano.CompareAndSwap(last, nowNano) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		inUse := int64(ms.HeapInuse)
		if inUse >= (m.softLimit*85)/100 {
			m.pressured.Store(true)
		} else if inUse < (m.softLimit*75)/100 {
			m.pressured.Store(false)
		}
	}
	return m.pressured.Load()
}

type damperEntry struct {
	windowStart time.Time
	touched     time.Time
	hits        int
}

type damperShard struct {
	mu      sync.Mutex
	entries map[string]*damperEntry
}

// eventDamper samples full forensic data for repeated matches. Each match
// still reaches the durable outbox and Core, with metadata when evidence is sampled out.
type eventDamper struct {
	shards [damperShardCount]damperShard
}

func newEventDamper() *eventDamper {
	d := &eventDamper{}
	for i := range d.shards {
		d.shards[i].entries = map[string]*damperEntry{}
	}
	return d
}

func (d *eventDamper) keepEvidence(ruleID, ip, mode string, now time.Time) bool {
	if d == nil {
		return true
	}
	key := ruleID + "|" + ip + "|" + mode
	shard := &d.shards[shardIndex(key)%damperShardCount]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	e := shard.entries[key]
	if e == nil {
		if len(shard.entries) >= maxDamperEntriesPerShrd {
			var victim string
			var oldest time.Time
			probed := 0
			for k, item := range shard.entries {
				probed++
				if now.Sub(item.windowStart) >= damperWindow {
					delete(shard.entries, k)
					victim = ""
					break
				}
				if victim == "" || item.touched.Before(oldest) {
					victim = k
					oldest = item.touched
				}
				if probed >= 16 {
					break
				}
			}
			if victim != "" {
				delete(shard.entries, victim)
			}
		}
		e = &damperEntry{windowStart: now, touched: now}
		shard.entries[key] = e
	}
	e.touched = now
	if now.Sub(e.windowStart) >= damperWindow {
		e.windowStart = now
		e.hits = 0
	}
	if e.hits >= damperFullEvidenceHits {
		return false
	}
	e.hits++
	return true
}
