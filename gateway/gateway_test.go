package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

type sink chan contracts.Event

func (s sink) TryRecord(v contracts.Event) bool {
	select {
	case s <- v:
		return true
	default:
		return false
	}
}

func TestSingleSite(t *testing.T) {
	p := contracts.Policy{Site: "Example.test:443", Mode: "waf", Origin: "https://127.0.0.1:8443"}
	got, err := Normalize(p)
	if err != nil || got.Site != "example.test" {
		t.Fatal(got, err)
	}
	for _, s := range []string{"", "a,b", "*", "*.example.test", "a b", "a:0", "https://example.test", "bad.com/path", "a:99999", "a:80@b"} {
		bad := p
		bad.Site = s
		if _, err := Normalize(bad); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	bad := p
	bad.Mode = contracts.Honeypot
	if _, err := New(bad, nil); err == nil {
		t.Fatal("honeypot accepted upstream")
	}
	p.DecoyPath = "/robots.txt"
	if _, err := New(p, nil); err == nil {
		t.Fatal("took over existing path")
	}
}
func TestObserveLeavesRequestAndResponseIntact(t *testing.T) {
	big := bytes.Repeat([]byte("article-"), (9<<20)/8)
	sensitive := "java.lang.NullPointerException\n\tat example.Service.handle(Service.java:20)"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Firebreak-Real-IP") != "" {
			t.Error("untrusted proxy header")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(data, big) {
			t.Errorf("changed payload %d %v", len(data), err)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(500)
		io.WriteString(w, sensitive)
	}))
	defer origin.Close()
	events := make(sink, 50)
	g, err := New(contracts.Policy{Mode: "waf", Site: "example.test", Origin: origin.URL}, events)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	r := httptest.NewRequest("POST", "/article", bytes.NewReader(big))
	r.Host = "example.test:443"
	r.Header.Set("X-Firebreak-Real-IP", "192.0.2.5")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 500 || w.Body.String() != sensitive {
		t.Fatal("changed response", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(g.slots) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	s := g.Stats()
	if s.Partial != 1 || s.Blocked != 0 || s.Failed != 0 {
		t.Fatal(s)
	}
	for len(events) > 0 {
		if e := <-events; e.Result.Action != "observe" {
			t.Fatal(e)
		}
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Host = "other.test"
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 421 {
		t.Fatal("wrong host forwarded")
	}
}
func TestIsolatedHoneypot(t *testing.T) {
	events := make(sink, 8)
	g, err := New(contracts.Policy{Mode: "honeypot", Site: "example.test"}, events)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("GET", "/private?q=never_record", nil)
			r.Host = "example.test"
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != 200 || strings.Contains(w.Body.String(), "never_record") {
				t.Error("bad isolated response")
			}
		}()
	}
	wg.Wait()
	if len(events) != 5 {
		t.Fatal(len(events))
	}
	first := <-events
	if first.Kind != "honeypot" || first.Session == nil {
		t.Fatal(first)
	}
	for len(events) > 0 {
		e := <-events
		if e.Session.ID != first.Session.ID || e.ID == first.ID {
			t.Fatal("session accounting")
		}
	}
}
func TestExplicitPolicyOnly(t *testing.T) {
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer o.Close()
	for _, enforce := range []bool{false, true} {
		events := make(sink, 20)
		g, err := New(contracts.Policy{Mode: "waf", Site: "site.test", Origin: o.URL, Enforce: enforce}, events)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/?p=../../etc/passwd", nil)
		r.Host = "site.test"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if (w.Code == 204) == enforce {
			t.Fatalf("unexpected status %d, enforce %v", w.Code, enforce)
		}
		select {
		case e := <-events:
			if !enforce && e.Result.Action != "observe" {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("expected local evidence")
		}
		g.Close()
	}
}
