package blockpage

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestDenialRepresentations(t *testing.T) {
	for _, tt := range []struct{ accept, contentType string }{
		{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "text/html"},
		{"application/json,text/html;q=0.1", "application/json"},
		{"text/html;q=0, application/json", "application/json"},
		{"text/html;q=0,*/*", "text/plain"},
		{"*/*", "text/plain"}, {"", "text/plain"}, {"text/event-stream", ""},
	} {
		r := httptest.NewRequest("GET", "/private?do-not-echo", nil)
		r.Header.Set("Accept", tt.accept)
		w := httptest.NewRecorder()
		if got := Write(w, r, 403); got != (tt.contentType != "") {
			t.Fatalf("%q: handled=%v", tt.accept, got)
		}
		if tt.contentType == "" {
			if w.Body.Len() != 0 || len(w.Header()) != 0 {
				t.Fatal("fallback was modified")
			}
			continue
		}
		if w.Code != 403 || !strings.HasPrefix(w.Header().Get("Content-Type"), tt.contentType) || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || strings.Contains(w.Body.String(), "do-not-echo") || !strings.Contains(w.Body.String(), "万径 · 止戈") {
			t.Fatalf("%q: unexpected denial %d %v", tt.accept, w.Code, w.Header())
		}
		if tt.contentType == "application/json" {
			var msg struct {
				Error  string
				Status int
			}
			if json.Unmarshal(w.Body.Bytes(), &msg) != nil || msg.Error != "request_blocked" || msg.Status != 403 {
				t.Fatal(w.Body.String())
			}
		}
	}
}

func TestCompressedBrowserAndHead(t *testing.T) {
	r := httptest.NewRequest("GET", "/test", nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Encoding", "br, gzip")
	w := httptest.NewRecorder()
	Write(w, r, 429)
	if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Fatalf("gzip headers %v", w.Header())
	}
	z, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	z.Close()
	if !strings.Contains(string(b), `aria-label="HTTP 429"`) || !strings.Contains(string(b), "请稍后重试") || strings.Contains(string(b), "<form") {
		t.Fatal("incorrect 429 page")
	}
	r.Method = "HEAD"
	head := httptest.NewRecorder()
	Write(head, r, 429)
	if head.Body.Len() != 0 || head.Header().Get("Content-Length") != w.Header().Get("Content-Length") {
		t.Fatal("HEAD disagrees with GET")
	}
	r.Method = "GET"
	r.Header.Set("Accept-Encoding", "*;q=1,gzip;q=0")
	plain := httptest.NewRecorder()
	Write(plain, r, 429)
	if plain.Header().Get("Content-Encoding") != "" || plain.Body.String() != string(b) {
		t.Fatal("explicit gzip opt-out ignored")
	}
}

func TestReplaceRemovesOriginEntity(t *testing.T) {
	r := httptest.NewRequest("HEAD", "/test", nil)
	r.Header.Set("Accept", "text/html")
	resp := &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Content-Disposition": {"attachment"}, "Set-Cookie": {"private=1"}, "Access-Control-Allow-Origin": {"https://example.test"}}, Body: io.NopCloser(strings.NewReader("original")), Trailer: http.Header{"Digest": {"private"}}, TransferEncoding: []string{"chunked"}}
	if !Replace(resp, 403, nil) || resp.StatusCode != 403 || resp.Body != http.NoBody || resp.ContentLength <= 0 || len(resp.Trailer) > 0 || len(resp.TransferEncoding) > 0 {
		t.Fatal("origin representation survived replacement")
	}
	if resp.Header.Get("Content-Disposition") != "" || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Access-Control-Allow-Origin") != "https://example.test" {
		t.Fatalf("headers %v", resp.Header)
	}
}
