package engine

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

type blockingReader struct {
	started chan struct{}
	release chan struct{}
	payload string
	read    bool
	once    sync.Once
}

func (b *blockingReader) Read(dst []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	if b.read {
		return 0, io.EOF
	}
	b.read = true
	n := copy(dst, b.payload)
	return n, io.EOF
}

func (b *blockingReader) Close() error { return nil }

func TestSlowBodyReadDoesNotStarveInspectionSlots(t *testing.T) {
	e, err := NewWithOptions(t.TempDir(), "edge-slow", Options{
		MaxConcurrency: 1,
		QueueTimeout:   -1,
		OverloadMode:   OverloadFailClosed,
	})
	if err != nil {
		t.Fatal(err)
	}
	slowBody := &blockingReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
		payload: "safe-upload",
	}
	slowReq := httptest.NewRequest(http.MethodPost, "http://example.test/upload", slowBody)
	slowReq.Header.Set("X-Firebreak-Real-IP", "192.0.2.10")
	slowDone := make(chan bool, 1)
	go func() {
		w := httptest.NewRecorder()
		slowDone <- e.Serve(w, slowReq)
	}()
	<-slowBody.started

	// While the slow POST is blocked reading its body, fast GET requests must
	// still pass inspection without hitting 503.
	for i := 0; i < 16; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://example.test/page/%d", i), nil)
		req.Header.Set("X-Firebreak-Real-IP", "192.0.2.11")
		w := httptest.NewRecorder()
		if e.Serve(w, req) {
			t.Fatalf("fast request %d blocked with %d while slow body was reading", i, w.Code)
		}
	}
	close(slowBody.release)
	if <-slowDone {
		t.Fatal("legitimate slow request should not be blocked")
	}
	if rep := e.Report(); rep.OverloadDropped != 0 || rep.Inspected != 17 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestOverloadQueueWaitAndFailModes(t *testing.T) {
	t.Run("queue-wait-succeeds-when-slot-frees", func(t *testing.T) {
		e, err := NewWithOptions(t.TempDir(), "edge-queue", Options{
			MaxConcurrency: 1,
			QueueTimeout:   200 * time.Millisecond,
			OverloadMode:   OverloadFailClosed,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Occupy the single inspection slot briefly.
		e.slots <- struct{}{}
		go func() {
			time.Sleep(25 * time.Millisecond)
			<-e.slots
		}()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/ok", nil)
		w := httptest.NewRecorder()
		if e.Serve(w, req) {
			t.Fatalf("request dropped despite slot freeing within QueueTimeout: %d", w.Code)
		}
		if e.Report().OverloadDropped != 0 {
			t.Fatal("unexpected OverloadDropped")
		}
	})

	t.Run("fail-closed-returns-503-after-timeout", func(t *testing.T) {
		e, err := NewWithOptions(t.TempDir(), "edge-closed", Options{
			MaxConcurrency: 1,
			QueueTimeout:   15 * time.Millisecond,
			OverloadMode:   OverloadFailClosed,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.slots <- struct{}{}
		defer func() { <-e.slots }()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/ok", nil)
		w := httptest.NewRecorder()
		if !e.Serve(w, req) || w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on fail-closed overload, got %d", w.Code)
		}
		if w.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 503 overload")
		}
		if rep := e.Report(); rep.OverloadDropped != 1 || rep.OverloadPassed != 0 {
			t.Fatalf("wrong overload counters: %+v", rep)
		}
	})

	t.Run("fail-open-allows-request-and-counts", func(t *testing.T) {
		e, err := NewWithOptions(t.TempDir(), "edge-open", Options{
			MaxConcurrency: 1,
			QueueTimeout:   15 * time.Millisecond,
			OverloadMode:   OverloadFailOpen,
		})
		if err != nil {
			t.Fatal(err)
		}
		e.slots <- struct{}{}
		defer func() { <-e.slots }()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/ok", nil)
		w := httptest.NewRecorder()
		if e.Serve(w, req) {
			t.Fatalf("expected fail-open overload to pass, got %d", w.Code)
		}
		if rep := e.Report(); rep.OverloadPassed != 1 || rep.OverloadDropped != 0 {
			t.Fatalf("wrong overload counters: %+v", rep)
		}
	})
}

func TestHighConcurrencyMixedEnginesNoOverload(t *testing.T) {
	e, err := New(t.TempDir(), "edge-concurrent")
	if err != nil {
		t.Fatal(err)
	}
	base := p.Baseline()
	yakDef := base[0].Definition
	yakDef.Name = "yak-admin"
	yakDef.Engine = "yak"
	yakDef.Source = `match = func(req) { return str.HasPrefix(req.path, "/yak-blocked") }`

	suriDef := base[0].Definition
	suriDef.Name = "suricata-admin"
	suriDef.Engine = "suricata"
	suriDef.Source = `alert http any any -> any any (msg:"suri-blocked"; flow:established,to_server; http.uri; content:"/suri-blocked"; startswith; sid:1000099; rev:1;)`

	rules := append(base,
		p.Version{ID: "yak-rule", Revision: 1, Definition: yakDef},
		p.Version{ID: "suri-rule", Revision: 1, Definition: suriDef},
	)
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: rules}); err != nil {
		t.Fatal(err)
	}

	workers := runtime.GOMAXPROCS(0) * 4
	if workers < 8 {
		workers = 8
	}
	if workers > 64 {
		workers = 64
	}
	const perWorker = 8
	var blocked atomic.Int64
	var passed atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				path := fmt.Sprintf("/ok/%d/%d", id, i)
				wantBlock := false
				switch i % 4 {
				case 1:
					path = "/.env"
					wantBlock = true
				case 2:
					path = "/yak-blocked/panel"
					wantBlock = true
				case 3:
					path = "/suri-blocked/probe"
					wantBlock = true
				}
				req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
				req.Header.Set("X-Firebreak-Real-IP", fmt.Sprintf("198.51.100.%d", (id%250)+1))
				w := httptest.NewRecorder()
				got := e.Serve(w, req)
				if got != wantBlock {
					t.Errorf("path %s: blocked=%v want=%v status=%d", path, got, wantBlock, w.Code)
					return
				}
				if got {
					blocked.Add(1)
				} else {
					passed.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	rep := e.Report()
	if rep.OverloadDropped != 0 || rep.RuleErrors != 0 {
		t.Fatalf("unexpected overload/rule faults under %d concurrent workers: dropped=%d ruleErrors=%d", workers, rep.OverloadDropped, rep.RuleErrors)
	}
	if blocked.Load() != int64(workers*(perWorker*3/4)) || passed.Load() != int64(workers*(perWorker/4)) {
		t.Fatalf("unexpected counts blocked=%d passed=%d", blocked.Load(), passed.Load())
	}
}

func BenchmarkEngineServeFireTpl(b *testing.B) {
	e, err := New(b.TempDir(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/products/42", nil)
			req.Header.Set("X-Firebreak-Real-IP", "192.0.2.7")
			w := httptest.NewRecorder()
			if e.Serve(w, req) {
				b.Fatal("unexpected block")
			}
		}
	})
}

func BenchmarkEngineServeYak(b *testing.B) {
	e, err := New(b.TempDir(), "bench-yak")
	if err != nil {
		b.Fatal(err)
	}
	def := p.Baseline()[0].Definition
	def.Name = "yak-bench"
	def.Engine = "yak"
	def.Source = `match = func(req) { return str.HasPrefix(req.path, "/admin") && str.EqualFold(req.method, "POST") }`
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{{ID: "yak-1", Revision: 1, Definition: def}}}); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/products/42", nil)
			req.Header.Set("X-Firebreak-Real-IP", "192.0.2.7")
			w := httptest.NewRecorder()
			if e.Serve(w, req) {
				b.Fatal("unexpected block")
			}
		}
	})
}

func BenchmarkEngineServeSuricata(b *testing.B) {
	e, err := New(b.TempDir(), "bench-suri")
	if err != nil {
		b.Fatal(err)
	}
	def := p.Baseline()[0].Definition
	def.Name = "suri-bench"
	def.Engine = "suricata"
	def.Source = `alert http any any -> any any (msg:"admin probe"; flow:established,to_server; http.uri; content:"/admin"; startswith; sid:1000001; rev:1;)`
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{{ID: "suri-1", Revision: 1, Definition: def}}}); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/products/42", strings.NewReader("name=widget&qty=1"))
			req.Header.Set("X-Firebreak-Real-IP", "192.0.2.7")
			w := httptest.NewRecorder()
			if e.Serve(w, req) {
				b.Fatal("unexpected block")
			}
		}
	})
}
