package engine

import (
	"bytes"
	p "github.com/yaklang/firebreak/policy"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInferenceExceptionPreservesStreamsAndMetadata(t *testing.T) {
	dir := t.TempDir()
	e, err := New(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"}
	policy := p.Policy{Generation: 1, Rules: p.Baseline(), Exceptions: &p.ExceptionPolicy{Revision: 2, Sites: map[string]p.ExceptionSite{"ai.example": {Enabled: true, Paths: paths}}}}
	if _, err = e.Apply(policy); err != nil {
		t.Fatal(err)
	}
	body := `{"messages":[{"content":"training example <script> · PRIVATE-MARKER"}]}`
	for i, path := range paths {
		for _, observe := range []bool{false, true} {
			req := httptest.NewRequest("POST", "https://ai.example"+path, strings.NewReader(body))
			original := req.Body
			done := func() {}
			if observe {
				done = e.BeginObservation(req)
			} else if e.Serve(httptest.NewRecorder(), req) {
				t.Fatal("incorrect disposition")
			}
			if req.Body != original {
				t.Fatal("inference body was wrapped or consumed")
			}
			data, _ := io.ReadAll(req.Body)
			if string(data) != body {
				t.Fatal("body changed")
			}
			done()
			if observe {
				awaitObservation(t, e, uint64(i+1))
			}
			response := &http.Response{Request: req, StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: PRIVATE-MARKER\n\n")), Header: http.Header{"Content-Type": {"text/event-stream"}}}
			if err = e.InspectResponse(response, observe); err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(response.Body)
			if !bytes.Equal(b, []byte("data: PRIVATE-MARKER\n\n")) {
				t.Fatal("stream changed")
			}
		}
	}
	report := e.Report()
	if len(report.Matches) != 0 || report.ExceptionRevision != 2 || report.ExceptionCounts["ai.example"] != 6 {
		t.Fatal("unexpected exception report", report.ExceptionCounts, len(report.Matches))
	}
	req := httptest.NewRequest("POST", "https://ai.example/v1/messages?q=%3Cscript%3E", strings.NewReader(body))
	if !e.Serve(httptest.NewRecorder(), req) {
		t.Fatal("query inspection failed")
	}
	for _, m := range e.Report().Matches {
		if !m.MetadataOnly || len(m.Evidence) != 0 || m.Sample.Body != "" {
			t.Fatal("non-metadata evidence")
		}
	}
	for _, target := range []string{"https://other.example/v1/messages", "https://ai.example/v1/messages-other"} {
		if !e.Serve(httptest.NewRecorder(), httptest.NewRequest("POST", target, strings.NewReader(body))) {
			t.Fatal("imprecise match", target)
		}
	}
	restarted, err := New(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.Apply(p.Policy{Generation: 4, Rules: policy.Rules}); err != nil || restarted.Report().ExceptionRevision != 2 {
		t.Fatal("old core erased cache", err)
	}
	clean := p.Policy{Generation: 4, Rules: policy.Rules, Exceptions: &p.ExceptionPolicy{Revision: 3, Sites: map[string]p.ExceptionSite{}}}
	if _, err = restarted.Apply(clean); err != nil {
		t.Fatal(err)
	}
	if !restarted.Serve(httptest.NewRecorder(), httptest.NewRequest("POST", "https://ai.example/v1/messages", strings.NewReader(body))) {
		t.Fatal("revocation failed")
	}
}
