// Package netguard bounds per-IP and global in-flight requests, long-lived
// upgraded/streaming tunnels, and idle hijacked connections so one Edge node
// cannot be self-DDoSed or exhaust upstream connection pools.
package netguard

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxGlobalInFlight = 8192
	DefaultMaxPerIPInFlight  = 256
	DefaultMaxGlobalStreams  = 2048
	DefaultMaxPerIPStreams   = 32
	DefaultTunnelIdleTimeout = 5 * time.Minute
	guardShardCount          = 32
	maxGuardEntriesPerShard  = 512
	guardEventWindow         = 10 * time.Second
	guardMaxEventsPerWindow  = 4
)

type Options struct {
	MaxGlobalInFlight int
	MaxPerIPInFlight  int
	MaxGlobalStreams  int
	MaxPerIPStreams   int
	TunnelIdleTimeout time.Duration
}

type Stats struct {
	ActiveInFlight  int64  `json:"activeInFlight"`
	ActiveStreams   int64  `json:"activeStreams"`
	RejectedGlobal  uint64 `json:"rejectedGlobal"`
	RejectedPerIP   uint64 `json:"rejectedPerIp"`
	RejectedStreams uint64 `json:"rejectedStreams"`
}

type ipEntry struct {
	inFlight   int
	streams    int
	touched    time.Time
	eventStart time.Time
	events     int
}

type shard struct {
	mu      sync.Mutex
	entries map[string]*ipEntry
}

type Guard struct {
	maxGlobalInFlight int64
	maxPerIPInFlight  int
	maxGlobalStreams  int64
	maxPerIPStreams   int
	tunnelIdleTimeout time.Duration

	activeInFlight  atomic.Int64
	activeStreams   atomic.Int64
	rejectedGlobal  atomic.Uint64
	rejectedPerIP   atomic.Uint64
	rejectedStreams atomic.Uint64

	shards [guardShardCount]shard
}

func New(opts Options) *Guard {
	maxGlobalIn := opts.MaxGlobalInFlight
	if maxGlobalIn <= 0 {
		maxGlobalIn = DefaultMaxGlobalInFlight
	}
	maxPerIPIn := opts.MaxPerIPInFlight
	if maxPerIPIn <= 0 {
		maxPerIPIn = DefaultMaxPerIPInFlight
	}
	maxGlobalStr := opts.MaxGlobalStreams
	if maxGlobalStr <= 0 {
		maxGlobalStr = DefaultMaxGlobalStreams
	}
	maxPerIPStr := opts.MaxPerIPStreams
	if maxPerIPStr <= 0 {
		maxPerIPStr = DefaultMaxPerIPStreams
	}
	idle := opts.TunnelIdleTimeout
	if idle == 0 {
		idle = DefaultTunnelIdleTimeout
	} else if idle < 0 {
		idle = 0
	}
	g := &Guard{
		maxGlobalInFlight: int64(maxGlobalIn),
		maxPerIPInFlight:  maxPerIPIn,
		maxGlobalStreams:  int64(maxGlobalStr),
		maxPerIPStreams:   maxPerIPStr,
		tunnelIdleTimeout: idle,
	}
	for i := range g.shards {
		g.shards[i].entries = map[string]*ipEntry{}
	}
	return g
}

func (g *Guard) TunnelIdleTimeout() time.Duration {
	if g == nil {
		return DefaultTunnelIdleTimeout
	}
	return g.tunnelIdleTimeout
}

func (g *Guard) Stats() Stats {
	if g == nil {
		return Stats{}
	}
	return Stats{
		ActiveInFlight:  g.activeInFlight.Load(),
		ActiveStreams:   g.activeStreams.Load(),
		RejectedGlobal:  g.rejectedGlobal.Load(),
		RejectedPerIP:   g.rejectedPerIP.Load(),
		RejectedStreams: g.rejectedStreams.Load(),
	}
}

func (g *Guard) shardFor(ip string) *shard {
	var h uint32 = 2166136261
	for i := 0; i < len(ip); i++ {
		h ^= uint32(ip[i])
		h *= 16777619
	}
	return &g.shards[h%guardShardCount]
}

func ensureEntryLocked(s *shard, ip string, now time.Time) *ipEntry {
	e := s.entries[ip]
	if e != nil {
		e.touched = now
		return e
	}
	if len(s.entries) >= maxGuardEntriesPerShard {
		var (
			victimKey string
			victimAt  time.Time
			probed    int
		)
		for k, item := range s.entries {
			probed++
			if item.inFlight == 0 && item.streams == 0 {
				if victimKey == "" || item.touched.Before(victimAt) {
					victimKey = k
					victimAt = item.touched
				}
			}
			if probed >= 24 && victimKey != "" {
				break
			}
		}
		if victimKey == "" {
			return nil
		}
		delete(s.entries, victimKey)
	}
	e = &ipEntry{touched: now}
	s.entries[ip] = e
	return e
}

func (g *Guard) tryReserveGlobal(counter *atomic.Int64, limit int64) bool {
	for {
		cur := counter.Load()
		if cur >= limit {
			return false
		}
		if counter.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// TryAcquireRequest admits an HTTP request subject to global and per-IP in-flight bounds.
func (g *Guard) TryAcquireRequest(ip string, now time.Time) (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	if !g.tryReserveGlobal(&g.activeInFlight, g.maxGlobalInFlight) {
		g.rejectedGlobal.Add(1)
		return nil, false
	}
	if ip == "" {
		var once sync.Once
		return func() {
			once.Do(func() { g.activeInFlight.Add(-1) })
		}, true
	}
	s := g.shardFor(ip)
	s.mu.Lock()
	e := ensureEntryLocked(s, ip, now)
	if e == nil || e.inFlight >= g.maxPerIPInFlight {
		s.mu.Unlock()
		g.activeInFlight.Add(-1)
		g.rejectedPerIP.Add(1)
		return nil, false
	}
	e.inFlight++
	s.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			if cur := s.entries[ip]; cur != nil && cur.inFlight > 0 {
				cur.inFlight--
				if cur.inFlight == 0 && cur.streams == 0 && cur.events == 0 {
					delete(s.entries, ip)
				}
			}
			s.mu.Unlock()
			g.activeInFlight.Add(-1)
		})
	}, true
}

// TryAcquireStream admits a long-lived SSE, gRPC-stream, or hijacked WebSocket stream.
func (g *Guard) TryAcquireStream(ip string, now time.Time) (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	if !g.tryReserveGlobal(&g.activeStreams, g.maxGlobalStreams) {
		g.rejectedStreams.Add(1)
		return nil, false
	}
	if ip == "" {
		var once sync.Once
		return func() {
			once.Do(func() { g.activeStreams.Add(-1) })
		}, true
	}
	s := g.shardFor(ip)
	s.mu.Lock()
	e := ensureEntryLocked(s, ip, now)
	if e == nil || e.streams >= g.maxPerIPStreams {
		s.mu.Unlock()
		g.activeStreams.Add(-1)
		g.rejectedStreams.Add(1)
		return nil, false
	}
	e.streams++
	s.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			if cur := s.entries[ip]; cur != nil && cur.streams > 0 {
				cur.streams--
				if cur.inFlight == 0 && cur.streams == 0 && cur.events == 0 {
					delete(s.entries, ip)
				}
			}
			s.mu.Unlock()
			g.activeStreams.Add(-1)
		})
	}, true
}

// ShouldEmitEvent dampens duplicate block/shield/guard telemetry per IP.
func (g *Guard) ShouldEmitEvent(ip string, now time.Time) bool {
	if g == nil || ip == "" {
		return true
	}
	s := g.shardFor(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := ensureEntryLocked(s, ip, now)
	if e == nil {
		return false
	}
	if e.eventStart.IsZero() || now.Sub(e.eventStart) >= guardEventWindow {
		e.eventStart = now
		e.events = 0
	}
	e.events++
	return e.events <= guardMaxEventsPerWindow
}

// WrapTunnelConn clears any pre-hijack deadline, enforces a sliding idle timeout
// across Read/Write so abandoned WebSocket tunnels cannot leak sockets, and invokes
// release when Closed.
func (g *Guard) WrapTunnelConn(conn net.Conn, writtenCounter *atomic.Int64, release func()) net.Conn {
	if conn == nil {
		if release != nil {
			release()
		}
		return nil
	}
	idle := g.TunnelIdleTimeout()
	var deadline time.Time
	if idle > 0 {
		deadline = time.Now().Add(idle)
	}
	_ = conn.SetDeadline(deadline)
	return &managedTunnelConn{
		Conn:    conn,
		idle:    idle,
		written: writtenCounter,
		release: release,
	}
}

type managedTunnelConn struct {
	net.Conn
	idle    time.Duration
	written *atomic.Int64
	release func()
	once    sync.Once
}

func (c *managedTunnelConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.idle > 0 {
		_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	}
	return n, err
}

func (c *managedTunnelConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if c.written != nil {
			c.written.Add(int64(n))
		}
		if c.idle > 0 {
			_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
		}
	}
	return n, err
}

func (c *managedTunnelConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return err
}
