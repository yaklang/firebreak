package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

func TestLocalTextPolicy(t *testing.T) {
	e, err := NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	const example = "alert(1)"
	const sql = "说明：1 AND 1=1 会被拦截"
	const host = "docs.invalid"
	get := func(host, path, query string) string {
		return "GET " + path + "?" + query + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	}
	post := func(method, body string) string {
		return fmt.Sprintf("%s /edit HTTP/1.1\r\nHost: docs.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", method, len(body), body)
	}
	check := func(wire string, block bool) {
		t.Helper()
		for _, observe := range []bool{false, true} {
			status, hits, err := e.Exercise(context.Background(), policy.Sample{RawRequest: wire}, 1, observe)
			if err != nil || (status == http.StatusForbidden) != (block && !observe) || len(hits) == 0 {
				t.Errorf("%q observe=%v status=%d hits=%d err=%v", wire, observe, status, len(hits), err)
			} else if !block && (hits[0].Decision != "observe" || hits[0].WouldDecision != "") {
				t.Errorf("text action %q/%q", hits[0].Decision, hits[0].WouldDecision)
			}
		}
	}
	q := "message=" + url.QueryEscape(example)
	body := `{"description":"alert(1)"}`
	check(get(host, "/help", q), true)
	check(post("POST", body), true)
	check(get(host, "/help", "message="+url.QueryEscape(sql)), false)
	cfg := LocalPolicy(2, nil)
	cfg.SecVec.LocalTextFields = []policy.SecVecTextField{
		{Host: host, Path: "/help", Method: "GET", Source: "query", Name: "message"},
		{Host: host, Path: "/edit", Method: "POST", Source: "json", Name: "description"},
	}
	if _, err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.SecVec.LocalTextFields[0].Path = "/modified"
	check(get(host, "/help", q), false)
	check(post("POST", body), false)
	for _, wire := range []string{
		get("other.invalid", "/help", q),
		get(host, "/other", q),
		get(host, "/help", "href="+url.QueryEscape(example)),
		get(host, "/help", q+"&message=safe"),
		get(host, "/help", q+"&item="+url.QueryEscape("42 AND 7=7")),
		get(host, "/help", "message="+url.QueryEscape("42 AND 7=7")),
		post("PUT", body),
		post("POST", `{"description":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`),
		post("POST", `{"description":"alert(1)","description":"note"}`),
		post("POST", `{"description":"alert(1)","item":"42 AND 7=7"}`),
	} {
		check(wire, true)
	}
}

func TestLocalTextNeedsOriginalField(t *testing.T) {
	scope := []policy.SecVecTextField{{Host: "docs.invalid", Path: "/edit", Method: "POST", Source: "json", Name: "message"}}
	h := secvec.ParamHit{Name: "message", Location: secvec.LocBody, Value: "alert(1)", Verdict: secvec.Prediction{Label: secvec.ClassXSS}}
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"message":"alert(1)"}`, true},
		{`{"message":"alert(1)","message":"alert(1)"}`, false},
		{`{"nested":{"message":"alert(1)"}}`, false},
		{`{"message":"alert(1)"}{}`, false},
		{`{"message":"%61lert(1)"}`, false},
		{`{"message":"alert(1)"`, false},
	} {
		r, _ := http.NewRequest("POST", "http://docs.invalid/edit", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		if localTextEvidence(r, []byte(tc.body), h, scope) != tc.ok {
			t.Errorf("unexpected scope %s", tc.body)
		}
		r.ContentLength++
		if localTextEvidence(r, []byte(tc.body), h, scope) {
			t.Error("incomplete body")
		}
	}
}
