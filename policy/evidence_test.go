package policy

import (
	"strings"
	"testing"
	"time"
)

func TestHTTPEvidenceRedactionRoundTripAndExportSample(t *testing.T) {
	ev := &HTTPEvidence{
		Schema:     EvidenceSchemaV1,
		CapturedAt: time.Now().UTC(),
		TraceID:    "trace-12345",
		Site:       EvidenceSite{ID: "s1", Host: "api.example.test", ProtectionMode: "enforce"},
		Client:     EvidenceClient{IP: "203.0.113.8", UserAgent: "curl/8.0"},
		HTTPRequest: EvidenceHTTPRequest{
			Method: "POST",
			Proto:  "HTTP/1.1",
			RawURI: "/api/login?next=1",
			Host:   "api.example.test",
			Headers: []EvidenceHeader{
				{Name: "Authorization", Value: "Bearer secret-jwt-token-9999"},
				{Name: "X-Custom", Value: "clean-value"},
			},
			BodyEncoding:   "utf-8",
			Body:           `{"user":"alice","password":"SuperSecretPassword!"}`,
			BodyTotalBytes: 50,
		},
		HTTPResponse: EvidenceHTTPResponse{
			Present:    true,
			Source:     "origin",
			StatusCode: 500,
			LatencyMS:  19,
			Headers:    []EvidenceHeader{{Name: "Content-Type", Value: "application/json"}},
			Body:       `{"error":"You have an error in your SQL syntax"}`,
		},
		MatchForensics: EvidenceMatchForensics{
			Engine:   "firetpl",
			RuleID:   "fb-sqli-error-confirmed",
			Revision: 1,
			Phase:    "request+response",
			Decision: "block",
			FastPatternHits: []EvidenceFastPatternHit{
				{Channel: "request", Pattern: "login", Offset: 5},
			},
			MatchedClauses: []EvidenceMatchedClause{
				{Channel: "response", Name: "db_err", Type: "regex", Part: "body", Pattern: "sql syntax", Snippet: "You have an error in your SQL syntax", OffsetStart: 10, OffsetEnd: 46},
			},
		},
	}

	RedactHTTPEvidence(ev, "mask")
	if strings.Contains(ev.HTTPRequest.Headers[0].Value, "secret-jwt-token-9999") {
		t.Fatalf("Authorization token leaked in masked header: %s", ev.HTTPRequest.Headers[0].Value)
	}
	if strings.Contains(ev.HTTPRequest.Body, "SuperSecretPassword!") {
		t.Fatalf("password leaked in masked JSON body: %s", ev.HTTPRequest.Body)
	}
	if ev.HTTPRequest.Headers[1].Value != "clean-value" {
		t.Fatalf("clean header altered: %+v", ev.HTTPRequest.Headers[1])
	}

	encoded, err := EncodeHTTPEvidence(ev)
	if err != nil {
		t.Fatalf("EncodeHTTPEvidence: %v", err)
	}
	decoded, err := DecodeHTTPEvidence(encoded)
	if err != nil {
		t.Fatalf("DecodeHTTPEvidence: %v", err)
	}
	if decoded.MatchForensics.RuleID != "fb-sqli-error-confirmed" || !decoded.HTTPResponse.Present || decoded.HTTPResponse.StatusCode != 500 {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}

	sample := ExportFirebreakDevSample(decoded, "sqli-replay")
	if sample["name"] != "sqli-replay" || sample["response"] == nil || sample["request"] == nil {
		t.Fatalf("unexpected exported sample: %+v", sample)
	}
}

func TestRedactTextSnippetBoundsAndMasksSecrets(t *testing.T) {
	t.Parallel()
	if got := RedactTextSnippet("<img src=x onerror=alert(1)>", "body_html", "mask", 160); got != "<img src=x onerror=alert(1)>" {
		t.Fatalf("ordinary payload snippet altered: %q", got)
	}
	if got := RedactTextSnippet("Bearer super-secret-jwt-token-12345", "Authorization", "mask", 160); strings.Contains(got, "super-secret-jwt-token-12345") {
		t.Fatalf("sensitive header snippet leaked plaintext: %q", got)
	}
	if got := RedactTextSnippet(`{"password":"MySecretValue99"}`, "payload", "mask", 160); strings.Contains(got, "MySecretValue99") {
		t.Fatalf("JSON secret snippet leaked plaintext: %q", got)
	}
	long := strings.Repeat("中", 80) // 240 UTF-8 bytes
	cut := RedactTextSnippet(long, "body_html", "mask", 160)
	if len(cut) > 160 || !strings.HasPrefix(long, cut) {
		t.Fatalf("UTF-8 boundary truncation failed: len=%d cut=%q", len(cut), cut)
	}
}
