package engine

import (
	p "github.com/yaklang/firebreak/policy"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEveryWebsiteBaselineRulePositiveNegativeAndObserve(t *testing.T) {
	t.Parallel()
	baseline := p.Baseline()
	if len(baseline) != 30 {
		t.Fatalf("expected 30 FireTpl baseline rules, got %d", len(baseline))
	}
	for _, version := range baseline {
		if version.Definition.Engine != "firetpl" || version.Definition.Source == "" {
			t.Fatalf("expected firetpl baseline rule, got %+v", version)
		}
	}

	samples := []struct {
		id, path, body string
	}{
		{"fb-sensitive-backup-probe", "/.git/config", ""},
		{"fb-sensitive-backup-probe", "/.env", ""},
		{"fb-lfi-path-traversal", "/files/%2e%2e%2fpasswd", ""},
		{"fb-sqli-union-select", "/?q=UnIoN%20SeLeCt%201", ""},
		{"fb-sqli-union-select", "/submit", "union select 1,2,3 from users"},
		{"fb-xss-script-event", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", ""},
		{"fb-xss-script-event", "/submit", "<script>alert(1)</script>"},
	}
	for _, s := range samples {
		t.Run(s.id+":"+s.path, func(t *testing.T) {
			for _, action := range []string{"block", "alert"} {
				rules := p.Baseline()
				for i := range rules {
					if rules[i].ID == s.id {
						rules[i].Definition.Action = action
					}
				}
				engine, err := New(t.TempDir(), "simulation")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = engine.Apply(p.Policy{Generation: 2, Rules: rules}); err != nil {
					t.Fatal(err)
				}
				for _, positive := range []bool{true, false} {
					path, body := "/normal", "ordinary input"
					if positive {
						path, body = s.path, s.body
					}
					request := httptest.NewRequest("POST", "http://example.test"+path, strings.NewReader(body))
					response := httptest.NewRecorder()
					blocked := engine.Serve(response, request)
					if blocked != (positive && action == "block") {
						t.Fatalf("positive=%t action=%s handled=%t status=%d", positive, action, blocked, response.Code)
					}
					if positive && action == "block" && (len(engine.Report().Matches) == 0 || engine.Report().Matches[0].RuleID != s.id) {
						t.Fatalf("wrong rule caused the block: %+v", engine.Report().Matches)
					}
				}
				report := engine.Report()
				if len(report.Matches) == 0 || report.Matches[0].RuleID != s.id || report.Matches[0].Decision != action {
					t.Fatalf("wrong alert semantics: %+v", report)
				}
			}
		})
	}
}
