package engine

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

func TestCompressedInspectionPreservesOriginBytes(t *testing.T) {
	e, err := New(t.TempDir(), "edge")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"<script>alert(1)</script>", "legitimate-compressed-body"} {
		var buffer bytes.Buffer
		z := gzip.NewWriter(&buffer)
		_, _ = z.Write([]byte(body))
		_ = z.Close()
		raw := append([]byte{}, buffer.Bytes()...)
		r := httptest.NewRequest("POST", "http://example.test/upload", bytes.NewReader(raw))
		r.Header.Set("Content-Encoding", "gzip")
		w := httptest.NewRecorder()
		blocked := e.Serve(w, r)
		if strings.Contains(body, "<script>") {
			if !blocked || w.Code != 403 {
				t.Fatal("compressed attack bypassed rules")
			}
		} else {
			if blocked {
				t.Fatal("legitimate compressed request blocked")
			}
			got := new(bytes.Buffer)
			_, _ = got.ReadFrom(r.Body)
			if !bytes.Equal(got.Bytes(), raw) {
				t.Fatal("compressed origin bytes changed")
			}
		}
	}
}

func request(e *Engine, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://example.test"+path, strings.NewReader(body))
	r.Header.Set("X-Firebreak-Real-IP", "192.0.2.7")
	w := httptest.NewRecorder()
	if !e.Serve(w, r) {
		w.WriteHeader(200)
	}
	return w
}
func TestEnforcementVolatilePolicyAndVersioning(t *testing.T) {
	dir := t.TempDir()
	e, err := New(dir, "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, body string
		code       int
	}{{"/docs", "hello", 200}, {"/.git/config", "", 403}, {"/?file=%252e%252e%252fetc/passwd", "", 403}, {"/search", "q=%3Cscript%3Esecret", 403}} {
		if w := request(e, tc.path, tc.body); w.Code != tc.code {
			t.Fatalf("%s: %d", tc.path, w.Code)
		}
	}
	policy := p.Policy{Generation: 1, Rules: p.Baseline()}
	customDef := p.BuildPathFireTpl("custom", "Custom Private Path", "/private", false, "block")
	policy.Rules = append(policy.Rules, p.Version{ID: "custom", Revision: 2, Definition: customDef})
	if _, err = e.Apply(policy); err != nil {
		t.Fatal(err)
	}
	if w := request(e, "/private", ""); w.Code != 403 || e.Report().Matches[len(e.Report().Matches)-1].RuleID != "custom" {
		t.Fatalf("custom rule not active: %v", w)
	}
	e, err = New(dir, "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	if w := request(e, "/private", ""); w.Code != 200 {
		t.Fatal("restart retained runtime policy")
	}
	if _, err = e.Apply(policy); err != nil {
		t.Fatal(err)
	}
	if w := request(e, "/private", ""); w.Code != 403 {
		t.Fatal("Core policy restore failed")
	}
	if _, err = e.Apply(p.Policy{Generation: 0, Rules: p.Baseline()}); err == nil {
		t.Fatal("stale policy accepted")
	}
	changed := policy
	changed.Rules = nil
	if _, err = e.Apply(changed); err == nil {
		t.Fatal("conflicting same-generation accepted")
	}
	if _, err = e.Apply(p.Policy{Generation: 2, Rules: p.Baseline()}); err != nil {
		t.Fatal(err)
	}
	if w := request(e, "/private", ""); w.Code != 200 {
		t.Fatal("withdraw did not remove rule")
	}
	for _, event := range e.Report().Matches {
		if event.Sample.Body != "" || strings.Contains(event.Sample.Path, "?") {
			t.Fatal("sensitive data retained")
		}
	}
}
func TestFrequencyTTLAndBodyIntegrity(t *testing.T) {
	t.Parallel()
	e, err := New(t.TempDir(), "edge")
	if err != nil {
		t.Fatal(err)
	}
	d := p.BuildPathFireTpl("rate", "Limited Rate Path", "/limited", false, "rate_limit")
	d.Strategy.RatePerSecond = 2
	expired := time.Now().Add(-time.Second)
	envDef := p.BuildPathFireTpl("expired", "Expired Env Probe", "/.env", false, "block")
	policy := p.Policy{Generation: 1, Rules: []p.Version{{ID: "rate", Revision: 1, Definition: d}, {ID: "expired", Revision: 1, Definition: envDef, ExpiresAt: &expired}}}
	if _, err = e.Apply(policy); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{200, 200, 429} {
		if got := request(e, "/limited", "").Code; got != want {
			t.Fatalf("request %d: %d want %d", i, got, want)
		}
	}
	if got := request(e, "/.git/config", "").Code; got != 200 {
		t.Fatal("expired rule blocked")
	}
	if len(e.Report().Rules) != 1 {
		t.Fatal("expired rule reported active")
	}
	w := request(e, "/upload", strings.Repeat("x", MaxBody+1))
	if w.Code != 413 {
		t.Fatal("body size not bounded")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); request(e, fmt.Sprintf("/ok/%d", i), "safe-body") }(i)
	}
	wg.Wait()
	r := httptest.NewRequest(http.MethodPost, "http://example.test/ok", strings.NewReader("exact-body"))
	w = httptest.NewRecorder()
	if e.Serve(w, r) {
		t.Fatal("legitimate request blocked")
	}
	b := make([]byte, 10)
	n, _ := r.Body.Read(b)
	if string(b[:n]) != "exact-body" {
		t.Fatal("body changed")
	}
	d.Action = "threshold"
	d.Strategy.HitCount = 2
	d.Strategy.WindowSeconds = 1
	d.Strategy.BlockSeconds = 3
	if _, err = e.Apply(p.Policy{Generation: 2, Rules: []p.Version{{ID: "threshold", Revision: 1, Definition: d}}}); err != nil {
		t.Fatal(err)
	}
	if request(e, "/limited", "").Code != 200 || request(e, "/limited", "").Code != 403 {
		t.Fatal("threshold did not block")
	}
	time.Sleep(1100 * time.Millisecond)
	if request(e, "/limited", "").Code != 403 {
		t.Fatal("threshold duration not preserved across window")
	}
}
