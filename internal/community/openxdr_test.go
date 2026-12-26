package community

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/policy"
)

func configureXDR(t *testing.T, endpoint string) {
	t.Helper()
	t.Setenv("FIREBREAK_OPENXDR_URL", endpoint)
	t.Setenv("FIREBREAK_OPENXDR_DEVICE", "web-1")
	t.Setenv("FIREBREAK_OPENXDR_TOKEN", "test-token")
	t.Setenv("FIREBREAK_OPENXDR_TOKEN_FILE", "")
}

func testExport(t *testing.T, dir string) *xdrExport {
	t.Helper()
	x, err := openXDR(dir)
	if err != nil || x == nil {
		t.Fatalf("open export: %v", err)
	}
	t.Cleanup(func() { x.db.Close() })
	return x
}

func TestOpenXDRConfig(t *testing.T) {
	dir := t.TempDir()
	configureXDR(t, "")
	if x, err := openXDR(dir); x != nil || err != nil {
		t.Fatal("export must be opt-in")
	}
	for _, base := range []string{"http://example.org", "http://localhost.example.org", "ftp://[::1]", "https://user@example.org", "https://example.org/?key=test", "https://example.org/#foo"} {
		t.Setenv("FIREBREAK_OPENXDR_URL", base)
		if _, err := openXDR(dir); err == nil {
			t.Errorf("accepted %s", base)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("disabled or invalid config created an outbox")
	}
	t.Setenv("FIREBREAK_OPENXDR_URL", "https://example.org/")
	t.Setenv("FIREBREAK_OPENXDR_TOKEN_FILE", filepath.Join(dir, "token"))
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	x := testExport(t, dir)
	if x.token != "from-file" || x.endpoint != "https://example.org/api/integration/v1/events" {
		t.Fatal("incorrect token source or endpoint")
	}
}

func testHit(uid string) xdrHit {
	return xdrHit{uid: uid, site: "example.org", ip: "192.0.2.1", method: "GET", path: "/path", engine: "firetpl", rule: uid, action: "observe", stamp: time.Now().Add(-2 * time.Minute).Truncate(time.Minute).UnixMilli()}
}

func testLines(t *testing.T, x *xdrExport, n int) []xdrLine {
	t.Helper()
	lines, err := x.ready(time.Now().Unix() / 60)
	if err != nil || len(lines) != n {
		t.Fatalf("expected %d lines, got %d: %v", n, len(lines), err)
	}
	return lines
}

func TestOpenXDRProjection(t *testing.T) {
	configureXDR(t, "http://127.0.0.1")
	x := testExport(t, t.TempDir())
	// Deliberately leave the local telemetry and capture queues unavailable.
	tele := telemetry{xdr: x}
	d := managedDecoys{xdr: x}
	at := time.Now().Add(-2 * time.Minute).Truncate(time.Minute)
	s := policy.Sample{Host: "example.org", IP: "::ffff:192.0.2.1", Method: "POST", Path: "/reset/private-path?key=private-query", Body: "private-body", RawRequest: "private-wire", Query: "private-query", Headers: map[string][]string{"Authorization": {"private-header"}, "Cookie": {"private-cookie"}}}
	ev := contracts.Event{ID: "one", Time: at, Result: contracts.DetectionResult{Action: "observe", Evidence: contracts.Evidence{Rule: "rule"}, Semantic: &contracts.SecVecVerdict{Tier: "T3_HIGH", ClassCN: "SQL injection", HTTP: json.RawMessage(`"private-field"`)}}}
	tele.detect(s, "secvec", "private-reason", ev)
	ev.ID, ev.Time = "two", at.Add(59*time.Second)
	tele.detect(s, "secvec", "private-reason", ev)
	ev.ID, ev.Result.Action = "three", "block"
	tele.detect(s, "secvec", "private-reason", ev)
	c := trapCapture{ID: "four", Time: at.UnixMilli(), IP: "192.0.2.1", Site: s.Host, Method: "GET", Path: "/login", Kind: "form", Body: "private-body", Reports: []trapReport{{Fields: map[string]string{"password": "private-pass"}}}}
	d.queue(isolatedVisit{capture: &c})
	c.ID, c.Important, c.Kind, c.Path = "five", true, "admin", "/%74oken/private-value"
	d.queue(isolatedVisit{capture: &c})
	var hits []xdrHit
	for len(x.in) > 0 {
		hits = append(hits, <-x.in)
	}
	if err := x.store(hits, xdrLimit); err != nil {
		t.Fatal(err)
	}
	if lines, err := x.ready(at.Unix() / 60); err != nil || len(lines) != 0 {
		t.Fatal("sent open bucket")
	}
	for i, line := range testLines(t, x, 4) {
		var v map[string]any
		if err := json.Unmarshal(line.body, &v); err != nil || bytes.Contains(line.body, []byte("private-")) || len(line.body) > 64<<10 {
			t.Fatalf("invalid or sensitive line %d", i)
		}
		meta := v["metadata"].(map[string]any)
		info := v["finding_info"].(map[string]any)
		src := v["evidences"].([]any)[0].(map[string]any)["src_endpoint"].(map[string]any)
		severity := []float64{4, 2, 1, 3}[i]
		if v["class_uid"] != 2004.0 || v["type_uid"] != 200401.0 || v["category_uid"] != 2.0 || v["activity_id"] != 1.0 || v["severity_id"] != severity || v["is_alert"] != (severity > 1) ||
			meta["version"] != "1.10.0" || meta["product"].(map[string]any)["name"] != "FireBreak" || meta["uid"] != []string{"one", "three", "four", "five"}[i] || info["uid"] != meta["uid"] || info["title"] != []string{"FireBreak WAF: SQL injection (rule)", "FireBreak WAF: SQL injection (rule)", "FireBreak honeypot: form", "FireBreak honeypot: admin"}[i] ||
			info["analytic"].(map[string]any)["uid"] != []string{"secvec:rule", "secvec:rule", "honeypot:form", "honeypot:admin"}[i] ||
			v["device"].(map[string]any)["hostname"] != "web-1" || src["ip"] != "192.0.2.1" {
			t.Fatalf("unexpected finding: %s", line.body)
		}
		if i == 0 && (v["time"] != float64(at.UnixMilli()) || v["end_time"] != float64(ev.Time.UnixMilli()) || v["message"] != "count=2 action=observe site=example.org POST /reset/…") {
			t.Fatalf("bad merge: %s", line.body)
		}
	}
}

func TestOpenXDRLimits(t *testing.T) {
	configureXDR(t, "http://[::1]")
	t.Setenv("FIREBREAK_OPENXDR_DEVICE", "2001:db8::1")
	x := testExport(t, t.TempDir())
	done := make(chan struct{})
	go func() {
		for i := 0; i <= cap(x.in); i++ {
			x.enqueue(xdrHit{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full queue blocked")
	}
	first := testHit("first")
	expired := testHit("expired")
	expired.stamp = time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	if err := x.store([]xdrHit{first, expired, testHit("kept")}, 2); err != nil {
		t.Fatal(err)
	}
	x.expire(time.Now())
	line := testLines(t, x, 1)[0]
	if x.dropped.Load() != 3 || !bytes.Contains(line.body, []byte(`"uid":"kept"`)) || !bytes.Contains(line.body, []byte(`"ip":"2001:db8::1"`)) || !bytes.Contains(line.body, []byte(`"severity_id":3`)) {
		t.Fatalf("wrong eviction or mapping: %s", line.body)
	}
}

func TestOpenXDRHostile(t *testing.T) {
	for path, want := range map[string]string{
		"/reset//code": "/reset/…", "/Reset/./code": "/Reset/…", "/reset/%2fcode": "/reset/…", "/activate/user/code": "/activate/…",
		"/static/../../etc/passwd": "/…", "/static/../../etc/hosts": "/static/../../etc/hosts", "/preset/a": "/preset/a",
	} {
		if got := xdrPath(path); got != want {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
	}
	for value, want := range map[string]time.Duration{"9": 9 * time.Second, "4294967295": 5 * time.Minute, "Fri, 31 Dec 2100 00:00:00 GMT": 5 * time.Minute, "0": time.Second, "": 2 * time.Second} {
		if got := retryDelay(value, 2*time.Second); got != want {
			t.Errorf("Retry-After %q: %s", value, got)
		}
	}
	configureXDR(t, "http://127.0.0.1")
	x := testExport(t, t.TempDir())
	hits := []xdrHit{testHit("same"), testHit("same"), testHit("same")}
	hits[0].site, hits[1].site = "a count=9\r\nb", strings.Repeat("a", 300)
	if err := x.store(hits, xdrLimit); err != nil {
		t.Fatal(err)
	}
	if line := testLines(t, x, 1)[0]; !bytes.Contains(line.body, []byte("count=3 action=observe site=- GET")) {
		t.Fatalf("the Host header split or altered a finding: %s", line.body)
	}
}

func TestOpenXDRDamagedOutbox(t *testing.T) {
	configureXDR(t, "http://127.0.0.1")
	for name, damage := range map[string]func([]byte) []byte{
		"header": func(b []byte) []byte { return bytes.Repeat([]byte("x"), len(b)) },
		"pages":  func(b []byte) []byte { return append(b[:4096:4096], bytes.Repeat([]byte("x"), len(b)-4096)...) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			x := testExport(t, dir)
			if err := x.store([]xdrHit{testHit("lost")}, xdrLimit); err != nil {
				t.Fatal(err)
			}
			x.db.Close()
			path := filepath.Join(dir, "openxdr.sqlite3")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, damage(b), 0600); err != nil {
				t.Fatal(err)
			}
			x = testExport(t, dir)
			if err := x.store([]xdrHit{testHit("next")}, xdrLimit); err != nil {
				t.Fatal(err)
			}
			testLines(t, x, 1)
			if aside, _ := filepath.Glob(path + ".corrupt-*"); len(aside) == 0 {
				t.Fatal("damaged outbox was not kept")
			}
		})
	}
}

func TestOpenXDRResume(t *testing.T) {
	received := make(chan []byte, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RequestURI() != "/api/integration/v1/events" || r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Error("unexpected request")
		}
		data, _ := io.ReadAll(r.Body)
		received <- data
		if len(received) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		w.WriteHeader(202)
	}))
	defer srv.Close()
	configureXDR(t, srv.URL)
	dir := t.TempDir()
	x := testExport(t, dir)
	if err := x.store([]xdrHit{testHit("saved")}, xdrLimit); err != nil {
		t.Fatal(err)
	}
	if d, stop := x.send(context.Background(), testLines(t, x, 1), 2*time.Second); stop || d != 2*time.Second {
		t.Fatal("connection loss must retry")
	}
	if err := x.db.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIREBREAK_OPENXDR_DEVICE", "changed")
	x = testExport(t, dir)
	if d, stop := x.send(context.Background(), testLines(t, x, 1), time.Second); stop || d != 0 || x.status()["pending"] != 0 || x.lastSuccess.IsZero() {
		t.Fatal("could not resume")
	}
	if len(received) != 2 || !bytes.Equal(<-received, <-received) {
		t.Fatal("retry changed the NDJSON")
	}
}

func TestOpenXDRResponses(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 413, 429, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.URL.Path == "/redirect" {
					t.Error("followed redirect")
				}
				if bytes.Count(body, []byte("\n")) < 3 && (status == 400 || status == 413) {
					w.WriteHeader(202)
					return
				}
				w.Header().Set("Location", "/redirect")
				w.Header().Set("Retry-After", "9")
				w.WriteHeader(status)
				fmt.Fprint(w, `{"error":{"message":"test-token","lines":[{"line":2},{"line":2}]}}`)
			}))
			defer srv.Close()
			configureXDR(t, srv.URL)
			x := testExport(t, t.TempDir())
			if err := x.store([]xdrHit{testHit("a"), testHit("b"), testHit("c")}, xdrLimit); err != nil {
				t.Fatal(err)
			}
			lines := testLines(t, x, 3)
			delay, stop := x.send(context.Background(), lines, time.Second)
			switch status {
			case 400:
				kept := testLines(t, x, 2)
				if stop || delay != 0 || x.dropped.Load() != 1 || kept[0].seq != lines[0].seq || kept[1].seq != lines[2].seq {
					t.Fatal("wrong lines removed")
				}
				x.send(context.Background(), kept, time.Second)
				testLines(t, x, 0)
			case 413:
				testLines(t, x, 0)
				if x.dropped.Load() != 0 {
					t.Fatal("failed to split")
				}
			case 429, 503:
				testLines(t, x, 3)
				if stop || delay != 9*time.Second {
					t.Fatal("ignored Retry-After")
				}
			default:
				testLines(t, x, 3)
				if !stop || !strings.Contains(x.lastError, fmt.Sprint(status)) {
					t.Fatal("must stop and report status")
				}
			}
			if strings.Contains(fmt.Sprint(x.status()), "test-token") {
				t.Fatal("token in status")
			}
		})
	}
}

func TestOpenXDRConsole(t *testing.T) {
	received := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case received <- b:
		default:
			t.Error("duplicate request")
		}
		w.WriteHeader(401)
		fmt.Fprint(w, "test-token")
	}))
	t.Cleanup(srv.Close)
	configureXDR(t, srv.URL)
	c := newTestConsole(t, t.TempDir())
	h := testHit("console")
	c.srv.insights.detect(policy.Sample{Host: h.site, Method: h.method, Path: h.path, IP: h.ip}, h.engine, "", contracts.Event{ID: h.uid, Time: time.UnixMilli(h.stamp), Result: contracts.DetectionResult{Action: h.action, Evidence: contracts.Evidence{Rule: h.rule}}})
	select {
	case b := <-received:
		if !bytes.Contains(b, []byte("firetpl:console")) {
			t.Fatal("missing WAF finding")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no delivery")
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		status := c.call(c.admin, "status", nil, 200)
		var response struct {
			OpenXDR struct {
				Pending   int
				LastError string
			}
		}
		if err := json.Unmarshal(status, &response); err != nil || bytes.Contains(status, []byte("test-token")) {
			t.Fatal("invalid or sensitive status")
		}
		if response.OpenXDR.Pending == 1 && strings.Contains(response.OpenXDR.LastError, "401") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("missing export status")
}
