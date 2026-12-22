package engine

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
)

func TestEdgeFireTplDualChannelSanitizeMultipartStreamingAndForensics(t *testing.T) {
	builtins := p.BaselineFireTpl()
	if len(builtins) != 30 {
		t.Fatalf("expected 30 FireTpl built-ins, got %d", len(builtins))
	}

	// Include a Suricata alert rule too so unified evidence backfill is exercised side-by-side!
	suriAlert := p.Version{
		ID:       "suri-http-admin-alert",
		Revision: 1,
		Definition: p.Definition{
			Name:        "Suricata Admin Probe Alert",
			Engine:      "suricata",
			Severity:    "medium",
			Kind:        "standard",
			Action:      "alert",
			Priority:    50,
			Diagnostics: p.Diagnostics{Level: "request"},
			Source:      `alert http any any -> any any (msg:"admin probe"; flow:established,to_server; http.uri; content:"/admin-audit"; startswith; sid:2999001; rev:1;)`,
			TargetIDs:   []string{"*"},
		},
	}

	engine, err := New(t.TempDir(), "edge-firetpl-e2e")
	if err != nil {
		t.Fatal(err)
	}
	policyRules := append([]p.Version{suriAlert}, builtins...)
	if _, err := engine.Apply(p.Policy{
		Generation: 1,
		Rules:      policyRules,
	}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	var originReceivedLen int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sqli-clean":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","note":"clean search for O'Brien AND something"}`))
		case r.URL.Path == "/sqli-vuln":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"You have an error in your SQL syntax near '''"}`))
		case r.URL.Path == "/api/leak-ak":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"awsKey":"AKIAIOSFODNN7EXAMPLE","ok":true}`))
		case r.URL.Path == "/admin-audit/ping":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"audit":"pong"}`))
		case r.URL.Path == "/upload-stream":
			body, _ := io.ReadAll(r.Body)
			originReceivedLen = len(body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("uploaded"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer origin.Close()

	targetURL, _ := url.Parse(origin.URL)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = pr.In.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			return engine.InspectResponse(resp, false)
		},
	}

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := &RequestContext{
			ExpectResponseHook: true,
			StartedAt:          time.Now().UTC(),
			SiteID:             "site-e2e",
			Host:               "shop.example.test",
			ClientIP:           "198.51.100.77",
			ProtectionMode:     "enforce",
		}
		r.Header.Set("X-Firebreak-Real-IP", "198.51.100.77")
		r = r.WithContext(AttachRequestContext(r.Context(), rc))
		defer engine.FlushPendingEvidence(rc)
		if engine.Serve(w, r) {
			return
		}
		rp.ServeHTTP(w, r)
	}))
	defer gw.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Dual Request+Response rule MUST pass when request has SQLi probe `' AND`
	//    but origin returns clean 200 without DB error!
	res1, err := client.Get(gw.URL + "/sqli-clean?id=1%27%20AND%201=1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res1.Body)
	_ = res1.Body.Close()
	if res1.StatusCode != http.StatusOK {
		t.Fatalf("Dual rule false-positived without DB error: status=%d", res1.StatusCode)
	}

	// 2. Dual Request+Response rule MUST block 403 when origin echoes SQL syntax error!
	res2, err := client.Get(gw.URL + "/sqli-vuln?id=1%27%20AND%201=1")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(res2.Body)
	_ = res2.Body.Close()
	if res2.StatusCode != http.StatusForbidden {
		t.Fatalf("Dual rule did not block confirmed SQL error: status=%d body=%s", res2.StatusCode, b2)
	}

	// 3. Response-Only DLP sanitize MUST redact AK/SK in place!
	res3, err := client.Get(gw.URL + "/api/leak-ak")
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(res3.Body)
	_ = res3.Body.Close()
	if res3.StatusCode != http.StatusOK || strings.Contains(string(b3), "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(string(b3), "[REDACTED_CLOUD_KEY]") {
		t.Fatalf("DLP sanitize failed: status=%d body=%s", res3.StatusCode, b3)
	}

	// 4. Streaming large multipart upload (> 2 MiB = 3 MiB!) MUST pass through cleanly with exact byte length!
	cleanMP := append([]byte("--b99\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7\n"), bytes.Repeat([]byte("Z"), 3<<20)...)
	cleanMP = append(cleanMP, []byte("\r\n--b99--\r\n")...)
	req4, _ := http.NewRequest(http.MethodPost, gw.URL+"/upload-stream", bytes.NewReader(cleanMP))
	req4.Header.Set("Content-Type", "multipart/form-data; boundary=b99")
	res4, err := client.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res4.Body)
	_ = res4.Body.Close()
	if res4.StatusCode != http.StatusCreated || originReceivedLen != len(cleanMP) {
		t.Fatalf("streaming large multipart upload broken: status=%d recv=%d want=%d", res4.StatusCode, originReceivedLen, len(cleanMP))
	}

	// 5. Evasion/malicious multipart upload MUST be blocked 403 by fb-upload-dangerous-script!
	badMP := "--b99\nContent-Disposition: form-data; name=\"img\"; filename=\"shell.php\"\n\n<?php system($_GET[1]); ?>\n--b99--\n"
	req5, _ := http.NewRequest(http.MethodPost, gw.URL+"/upload-stream", strings.NewReader(badMP))
	req5.Header.Set("Content-Type", "multipart/form-data; boundary=b99")
	res5, err := client.Do(req5)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res5.Body)
	_ = res5.Body.Close()
	if res5.StatusCode != http.StatusForbidden {
		t.Fatalf("malicious multipart upload was not blocked: status=%d", res5.StatusCode)
	}

	// 6. Suricata alert rule MUST capture unified fb-evidence/v1 with origin response backfilled!
	res6, err := client.Get(gw.URL + "/admin-audit/ping")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(res6.Body)
	_ = res6.Body.Close()
	if res6.StatusCode != http.StatusOK {
		t.Fatalf("Suricata alert blocked unexpectedly: status=%d", res6.StatusCode)
	}

	// Verify forensic evidence recorded in Engine!
	matches := engine.Report().Matches
	var foundDualEv, foundSuriBackfill bool
	for _, m := range matches {
		if m.RuleID == "fb-sqli-error-confirmed" && len(m.Evidence) > 0 {
			ev, decErr := p.DecodeHTTPEvidence(m.Evidence)
			if decErr != nil {
				t.Fatalf("decode Dual evidence: %v", decErr)
			}
			if ev.HTTPResponse.Present && ev.HTTPResponse.StatusCode == 500 && ev.HTTPResponse.RewrittenByWAF && ev.HTTPResponse.FinalStatusCode == 403 && len(ev.MatchForensics.MatchedClauses) >= 2 {
				foundDualEv = true
			}
		}
		if m.RuleID == "suri-http-admin-alert" && len(m.Evidence) > 0 {
			ev, decErr := p.DecodeHTTPEvidence(m.Evidence)
			if decErr != nil {
				t.Fatalf("decode Suricata evidence: %v", decErr)
			}
			if ev.HTTPResponse.Present && ev.HTTPResponse.StatusCode == 200 && strings.Contains(ev.HTTPResponse.Body, `"audit":"pong"`) && ev.MatchForensics.SuricataDetails != nil && ev.MatchForensics.SuricataDetails.SID == 2999001 {
				foundSuriBackfill = true
			}
		}
	}
	if !foundDualEv {
		t.Fatalf("missing rich Dual Request+Response fb-evidence/v1 record; matches=%d", len(matches))
	}
	if !foundSuriBackfill {
		t.Fatalf("missing Suricata HTTP alert with backfilled origin response in fb-evidence/v1; matches=%d", len(matches))
	}

	// 7. Verify global DisableResponse switch disables response-only DLP cleanly!
	if _, err := engine.Apply(p.Policy{
		Generation: 2,
		Channels:   firetpl.ChannelConfig{DisableResponse: true},
		Rules:      policyRules,
	}); err != nil {
		t.Fatal(err)
	}
	res7, err := client.Get(gw.URL + "/api/leak-ak")
	if err != nil {
		t.Fatal(err)
	}
	b7, _ := io.ReadAll(res7.Body)
	_ = res7.Body.Close()
	if !strings.Contains(string(b7), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected DisableResponse to skip DLP sanitization, got body=%s", b7)
	}

	// 8. Verify ExerciseHTTP works with 404 unique_paths frequency scan!
	res8, err := engine.ExerciseHTTP(context.Background(), p.Sample{
		IP: "203.0.113.55", Host: "app.example.test", Method: "GET", Path: "/not-found-test",
	}, &ExerciseOriginResponse{Status: 404, Body: "not found"}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if res8.Status != 404 {
		t.Fatalf("expected 404 passthrough under threshold=25, got %d", res8.Status)
	}
}

func TestResponseBlockPageRespectsShadowAndCustomRule(t *testing.T) {
	engine, err := New("", "block-test")
	if err != nil {
		t.Fatal(err)
	}
	var rule p.Version
	for _, r := range p.Baseline() {
		if r.ID == "fb-resp-dir-listing" {
			rule = r
			break
		}
	}
	const origin = "<title>Index of /documentation</title>"
	for i, tc := range []struct {
		observe, custom bool
		code            int
		want            string
	}{
		{true, false, 200, origin}, {false, false, 403, "请求已拦截"}, {false, true, 403, "site owned reply"},
	} {
		if tc.custom {
			rule.Definition.Source = strings.Replace(rule.Definition.Source, "Forbidden: Directory listing disabled by FireBreak", "site owned reply", 1)
		}
		rule.Revision = i + 1
		if _, err := engine.Apply(p.Policy{Generation: int64(i + 1), Rules: []p.Version{rule}}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/documentation/", nil)
		req.Header.Set("Accept", "text/html")
		resp := &http.Response{Request: req, StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(origin)), ContentLength: int64(len(origin))}
		if err := engine.InspectResponse(resp, tc.observe); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.code || !strings.Contains(string(got), tc.want) {
			t.Fatalf("observe=%v custom=%v: status=%d body=%q err=%v", tc.observe, tc.custom, resp.StatusCode, got, err)
		}
	}
}
