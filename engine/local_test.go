package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yaklang/firebreak/policy"
)

const demoRequest = "/showcase/orders?order=1+UNION+SELECT+1"

func TestLocalSemanticActionIsScopedToStandaloneWAF(t *testing.T) {
	local, err := NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	if r := local.Report(); len(r.Rules) != 0 || r.SecVec == nil || !r.SecVec.Enabled {
		t.Fatal("expected standalone SecVec without templates")
	}
	managed, err := New(t.TempDir(), "local")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = managed.Apply(LocalPolicy(1, nil)); err != nil {
		t.Fatal(err)
	}
	if !local.LocalSecVecEnforcement() || managed.LocalSecVecEnforcement() {
		t.Fatal("gateway must only count standalone SecVec as an enforcing policy")
	}
	for _, tc := range []struct {
		name      string
		engine    *Engine
		observe   bool
		mode      string
		block     bool
		suggested string
	}{
		{"managed", managed, false, "enforce", false, ""},
		{"standalone", local, false, "enforce", true, ""},
		{"observation", local, true, "enforce", false, "block"},
		{"explicit-observe", local, false, "observe", false, "block"},
		{"missing-mode", local, false, "", false, "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var matches []policy.Match
			e := tc.engine
			e.SetMatchSink(func(m policy.Match) { matches = append(matches, m) })
			defer e.SetMatchSink(nil)
			before := e.Report()
			r := httptest.NewRequest("GET", demoRequest, nil)
			rc := &RequestContext{ProtectionMode: tc.mode, Host: r.Host}
			w := httptest.NewRecorder()
			handled := e.serve(w, r.WithContext(AttachRequestContext(r.Context(), rc)), tc.observe)
			if handled != tc.block || (w.Code == http.StatusForbidden) != tc.block || rc.ReportedBlocked.Load() != tc.block {
				t.Fatalf("handled=%v, status=%d", handled, w.Code)
			}
			if len(matches) != 1 || matches[0].SecVec == nil || matches[0].WouldDecision != tc.suggested || (matches[0].Decision == "block") != tc.block {
				t.Fatalf("wrong decision %#v", matches)
			}
			after := e.Report()
			if (after.Blocked-before.Blocked == 1) != tc.block || (after.WouldBlock-before.WouldBlock == 1) != (tc.suggested == "block") {
				t.Fatal("incorrect action counters")
			}
		})
	}
	before := local.Report()
	sample := policy.Sample{RawRequest: "GET " + demoRequest + " HTTP/1.1\r\nHost: demo.test\r\n\r\n"}
	for _, observe := range []bool{false, true} {
		code, events, err := local.Exercise(context.Background(), sample, 1, observe)
		if err != nil || len(events) != 1 || events[0].SecVec == nil || (code == 403) == observe {
			t.Fatalf("exercise: %v %d %d", err, code, len(events))
		}
	}
	if after := local.Report(); before.SecVec.TotalEvaluated != after.SecVec.TotalEvaluated || before.Blocked != after.Blocked || before.WouldBlock != after.WouldBlock {
		t.Fatal("fixture polluted live telemetry")
	}
}
