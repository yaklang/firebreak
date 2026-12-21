package engine

import (
	"bytes"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

func awaitObservation(t *testing.T, e *Engine, n uint64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.Report().Observed >= n && len(e.observationSlots) == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("observation not completed: %+v", e.Report())
}
func TestHTTPShadowEveryBaselinePreservesBytesAndNeverBlocks(t *testing.T) {
	samples := map[string][2]string{
		"fb-sensitive-backup-probe": {"/.git/config", ""},
		"fb-lfi-path-traversal":     {"/?p=../../etc/passwd", ""},
		"fb-sqli-union-select":      {"/submit", "union select 1,2,3 from users"},
		"fb-xss-script-event":       {"/?q=%3Cscript%3E", ""},
	}
	byID := map[string]p.Version{}
	for _, r := range p.Baseline() {
		byID[r.ID] = r
	}
	for ruleID, sample := range samples {
		rule, ok := byID[ruleID]
		if !ok {
			t.Fatalf("missing baseline rule %s", ruleID)
		}
		t.Run(rule.ID, func(t *testing.T) {
			e, _ := New("", "shadow")
			if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{rule}}); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest("POST", "http://example.test"+sample[0], strings.NewReader(sample[1]))
			request.Header.Set("X-Original", "unchanged")
			finish := e.BeginObservation(request)
			got, err := io.ReadAll(request.Body)
			if err != nil || string(got) != sample[1] || request.Header.Get("X-Original") != "unchanged" {
				t.Fatal("observation changed request")
			}
			finish()
			finish()
			awaitObservation(t, e, 1)
			report := e.Report()
			if report.Blocked != 0 || report.WouldBlock != 1 || len(report.Matches) != 1 || report.Matches[0].Decision != "observe" || report.Matches[0].WouldDecision != "block" {
				t.Fatalf("wrong shadow decision: %+v", report)
			}
		})
	}
}
func TestShadowBusyAndLargeInvalidBodiesCannotStarveEnforcement(t *testing.T) {
	e, _ := New("", "shadow")
	var finish []func()
	for i := 0; i < 8; i++ {
		r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("stream"))
		finish = append(finish, e.BeginObservation(r))
	}
	skipped := e.BeginObservation(httptest.NewRequest("GET", "http://example.test/", nil))
	skipped()
	w := httptest.NewRecorder()
	if e.Serve(w, httptest.NewRequest("GET", "http://example.test/", nil)) {
		t.Fatal("shadow occupied enforcement slots")
	}
	for _, done := range finish {
		done()
	}
	awaitObservation(t, e, 8)
	for _, encoding := range []string{"gzip", "br", "identity"} {
		body := bytes.Repeat([]byte("x"), MaxBody+100)
		request := httptest.NewRequest("POST", "http://example.test/.env", bytes.NewReader(body))
		request.Header.Set("Content-Encoding", encoding)
		done := e.BeginObservation(request)
		got, err := io.ReadAll(request.Body)
		done()
		if err != nil || !bytes.Equal(body, got) || request.Header.Get("Content-Encoding") != encoding {
			t.Fatal("large or compressed request changed")
		}
	}
	awaitObservation(t, e, 11)
	report := e.Report()
	if report.Blocked != 0 || report.WouldBlock != 3 || report.ObservationSkipped != 1 || report.ObservationTruncated != 3 || report.ObservationErrors != 2 {
		t.Fatalf("wrong fail-open diagnostics: %+v", report)
	}
}
func TestShadowRateStateIsSeparateFromEnforcementAndOtherSites(t *testing.T) {
	e, _ := New("", "shadow")
	rule := p.Version{
		ID:         "limited",
		Revision:   1,
		Definition: p.BuildPathFireTpl("limited", "Limited Path", "/limited", false, "rate_limit"),
	}
	rule.Definition.Strategy.RatePerSecond = 1
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{rule}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", "http://example.test/limited", nil)
		e.BeginObservation(r)()
		awaitObservation(t, e, uint64(i+1))
	}
	for _, host := range []string{"example.test", "another.test"} {
		w := httptest.NewRecorder()
		if e.Serve(w, httptest.NewRequest("GET", "http://"+host+"/limited", nil)) {
			t.Fatal("observation polluted enforcement rate window")
		}
	}
}

func TestDetailedObservationReportsCompleteInput(t *testing.T) {
	engine, err := New(t.TempDir(), "observe-completeness")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, encoding  string
		partial, wantComplete bool
	}{
		{name: "bodyless", wantComplete: true},
		{name: "read full input", body: "test sample", wantComplete: true},
		{name: "closed before full input", body: "test sample", partial: true},
		{name: "sample exceeded capture limit", body: strings.Repeat("x", ObservationBodyLimit+1)},
		{name: "unreadable compressed input", body: "test sample", encoding: "gzip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "http://observe.example.test/contact", strings.NewReader(tc.body))
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			results := make(chan ObservationResult, 1)
			finish := engine.BeginObservationDetailed(req, func(result ObservationResult) {
				results <- result
			})
			var body io.Reader = req.Body
			if tc.partial {
				body = io.LimitReader(body, 1)
			}
			if _, err := io.Copy(io.Discard, body); err != nil {
				t.Fatal(err)
			}
			if err := req.Body.Close(); err != nil {
				t.Fatal(err)
			}
			finish()
			select {
			case result := <-results:
				if result.Complete != tc.wantComplete || result.Matched || result.WouldBlock {
					t.Fatalf("unexpected observation result %+v", result)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("inspection callback did not complete")
			}
		})
	}
}
