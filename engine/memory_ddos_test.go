package engine

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
)

func TestEngineBodyMemoryBudgetCapsConcurrentPayloads(t *testing.T) {
	const budget = 64 << 10
	e, err := NewWithOptions(t.TempDir(), "edge-budget", Options{
		MaxConcurrency:     64,
		QueueTimeout:       50 * time.Millisecond,
		OverloadMode:       OverloadFailClosed,
		MaxBodyMemoryBytes: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var closeOnce sync.Once
	defer closeOnce.Do(func() { close(release) })

	var wg sync.WaitGroup
	var maxObserved atomic.Int64
	var rejected503 atomic.Int64
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://example.test/up/%d", idx),
				&blockingReader{started: make(chan struct{}), release: release, payload: strings.Repeat("a", 16<<10)})
			req.ContentLength = 16 << 10
			req.Header.Set("X-Firebreak-Real-IP", "198.51.100.1")
			w := httptest.NewRecorder()
			if e.Serve(w, req) && w.Code == http.StatusServiceUnavailable {
				rejected503.Add(1)
			}
			_ = req.Body.Close()
		}(i)
	}

	// Sample BodyMemoryInUse briefly before releasing readers.
	for i := 0; i < 20; i++ {
		if cur := e.BodyMemoryInUse(); cur > maxObserved.Load() {
			maxObserved.Store(cur)
		}
		time.Sleep(3 * time.Millisecond)
	}
	closeOnce.Do(func() { close(release) })
	wg.Wait()

	if maxObserved.Load() > budget {
		t.Fatalf("body memory budget exceeded: observed=%d limit=%d", maxObserved.Load(), budget)
	}
	if e.BodyMemoryInUse() != 0 {
		t.Fatalf("body memory leak after completion: inUse=%d", e.BodyMemoryInUse())
	}
	if rejected503.Load() == 0 || e.BodyMemoryRejected() == 0 {
		t.Fatalf("expected body budget overload rejections, rejected503=%d metric=%d", rejected503.Load(), e.BodyMemoryRejected())
	}
}

func TestEngineReservesLengthlessBodiesBeforeRead(t *testing.T) {
	engine, err := NewWithOptions(t.TempDir(), "edge-budget", Options{
		OverloadMode: OverloadFailClosed, MaxBodyMemoryBytes: 128 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := p.Policy{Generation: 1, Exceptions: &p.ExceptionPolicy{
		Revision: 1, Sites: map[string]p.ExceptionSite{
			"example.test": {Enabled: true, Paths: []string{"/v1/messages"}},
		},
	}}
	if _, err := engine.Apply(policy); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/upload", "/v1/messages"} {
		body := &readCountBody{}
		req := httptest.NewRequest(http.MethodPost, "http://example.test"+path, body)
		req.ContentLength = -1
		res := httptest.NewRecorder()
		if !engine.Serve(res, req) || res.Code != http.StatusServiceUnavailable || body.reads != 0 {
			t.Fatalf("%s: status=%d, body reads=%d", path, res.Code, body.reads)
		}
	}
}

type readCountBody struct{ reads int }

func (b *readCountBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}
func (b *readCountBody) Close() error { return nil }

func TestForwardedBodyKeepsReservationUntilClose(t *testing.T) {
	engine, err := NewWithOptions(t.TempDir(), "edge-budget", Options{
		OverloadMode: OverloadFailClosed, MaxBodyMemoryBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	newRequest := func() *http.Request {
		return httptest.NewRequest(http.MethodPost, "http://example.test/form", strings.NewReader(strings.Repeat("a", 40<<10)))
	}
	first := newRequest()
	if engine.Serve(httptest.NewRecorder(), first) || engine.BodyMemoryInUse() == 0 {
		t.Fatal("forwarded body must retain reservation")
	}
	res := httptest.NewRecorder()
	if !engine.Serve(res, newRequest()) || res.Code != http.StatusServiceUnavailable {
		t.Fatal("concurrent reservation was not constrained")
	}
	if err := first.Body.Close(); err != nil {
		t.Fatal(err)
	}
	last := newRequest()
	if engine.BodyMemoryInUse() != 0 || engine.Serve(httptest.NewRecorder(), last) {
		t.Fatal("body reservation was not reusable after close")
	}
	_ = last.Body.Close()
}

func TestEngineRepeatEventDamperSamplesEvidenceAndKeepsAlerts(t *testing.T) {
	e, err := New(t.TempDir(), "edge-damper")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: p.Baseline()}); err != nil {
		t.Fatal(err)
	}
	var recorded atomic.Int64
	var fullEvidence atomic.Int64
	e.SetMatchSink(func(ev p.Match) {
		recorded.Add(1)
		if !ev.MetadataOnly && len(ev.Evidence) > 0 {
			fullEvidence.Add(1)
		}
	})
	for i := 0; i < 25; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/.git/config", nil)
		req.Header.Set("X-Firebreak-Real-IP", "203.0.113.55")
		w := httptest.NewRecorder()
		if !e.Serve(w, req) || w.Code != 403 {
			t.Fatalf("iter %d expected block, got %d", i, w.Code)
		}
	}
	if got := recorded.Load(); got != 25 {
		t.Fatalf("all 25 match records must reach the outbox, got %d", got)
	}
	if got := fullEvidence.Load(); got != damperFullEvidenceHits {
		t.Fatalf("full evidence must be sampled, got %d", got)
	}
}

func TestHTTP2ZeroLengthBodyDoesNotReserveBodyBudget(t *testing.T) {
	engine, err := NewWithOptions(t.TempDir(), "edge-h2-zero", Options{
		MaxConcurrency:     64,
		OverloadMode:       OverloadFailClosed,
		MaxBodyMemoryBytes: 128 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var rejected atomic.Int64
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://example.test/h2/%d", idx), io.NopCloser(bytes.NewReader(nil)))
			req.Proto = "HTTP/2.0"
			req.ProtoMajor = 2
			req.ProtoMinor = 0
			req.ContentLength = 0
			w := httptest.NewRecorder()
			if engine.Serve(w, req) {
				rejected.Add(1)
			}
			_ = req.Body.Close()
		}(i)
	}
	wg.Wait()
	if rejected.Load() != 0 || engine.BodyMemoryInUse() != 0 || engine.BodyMemoryRejected() != 0 {
		t.Fatalf("HTTP/2 zero-length GET unexpectedly reserved/rejected body budget: rejected=%d inUse=%d metric=%d",
			rejected.Load(), engine.BodyMemoryInUse(), engine.BodyMemoryRejected())
	}
}

func TestChunkedBodyShrinksReservationToActualBytes(t *testing.T) {
	engine, err := NewWithOptions(t.TempDir(), "edge-chunked-shrink", Options{
		OverloadMode:       OverloadFailClosed,
		MaxBodyMemoryBytes: 16 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("b", 1024)
	req := httptest.NewRequest(http.MethodPost, "http://example.test/chunked", io.NopCloser(strings.NewReader(payload)))
	req.ContentLength = -1
	res := httptest.NewRecorder()
	if engine.Serve(res, req) {
		t.Fatalf("chunked request unexpectedly blocked/errored: status=%d", res.Code)
	}
	if inUse := engine.BodyMemoryInUse(); inUse != 1024 {
		t.Fatalf("expected reservation shrunk to actual 1024 bytes, got %d", inUse)
	}
	if err := req.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if inUse := engine.BodyMemoryInUse(); inUse != 0 {
		t.Fatalf("expected body reservation 0 after Close, got %d", inUse)
	}
}

func TestCompressedBodyRetainsReservationThroughInspection(t *testing.T) {
	engine, err := New(t.TempDir(), "edge-compressed-budget")
	if err != nil {
		t.Fatal(err)
	}
	const payload = "example request body for the memory budget check"
	var wire bytes.Buffer
	compressor := gzip.NewWriter(&wire)
	if _, err := io.WriteString(compressor, payload); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	var decoded string
	var reservedDuringInspection int64
	engine.snapshot.Store(&policySnapshot{compiled: []compiled{{
		version: p.Version{ID: "budget-fixture", Revision: 1},
		match: func(sample p.Sample) (bool, error) {
			decoded = sample.Body
			reservedDuringInspection = engine.BodyMemoryInUse()
			return false, nil
		},
		breaker: &ruleBreaker{},
	}}})
	request := httptest.NewRequest(http.MethodPost, "http://example.test/budget", bytes.NewReader(wire.Bytes()))
	request.Header.Set("Content-Encoding", "gzip")
	inspectBudget := requestBodyReservation(request.ContentLength, 0, true)
	response := httptest.NewRecorder()
	if engine.Serve(response, request) {
		t.Fatalf("ordinary request was handled unexpectedly: %d", response.Code)
	}
	if decoded != payload || reservedDuringInspection != inspectBudget {
		t.Fatalf("inspection ran with %d of %d bytes reserved", reservedDuringInspection, inspectBudget)
	}
	if got := engine.BodyMemoryInUse(); got != int64(wire.Len()+1) {
		t.Fatalf("forwarded buffer uses %d reserved bytes, want %d", got, wire.Len()+1)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if engine.BodyMemoryInUse() != 0 {
		t.Fatal("forwarded body did not return its reservation")
	}
}

func BenchmarkEngineServeSmallGet(b *testing.B) {
	e, err := New(b.TempDir(), "bench")
	if err != nil {
		b.Fatal(err)
	}
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: p.Baseline()}); err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/static/app.js", nil)
	req.Header.Set("X-Firebreak-Real-IP", "192.0.2.99")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		if e.Serve(w, req) {
			b.Fatal("unexpected block")
		}
	}
}

func BenchmarkPeekRequestBodySmall(b *testing.B) {
	payload := strings.Repeat("hello=world&", 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/form", strings.NewReader(payload))
		req.ContentLength = int64(len(payload))
		res, err := firetpl.PeekRequestBody(req, 64<<10)
		if err != nil || len(res.WirePeek) != len(payload) {
			b.Fatalf("peek failed: len=%d err=%v", len(res.WirePeek), err)
		}
	}
}
