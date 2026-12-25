package community

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/firebreak/edge"
	"github.com/yaklang/firebreak/engine"
	gateway "github.com/yaklang/firebreak/internal/admission"
	"github.com/yaklang/firebreak/policy"
)

type consoleTest struct {
	t *testing.T
	http.Handler
	edge.LocalContext
	admin string
	srv   *server
}

const fixturePassword = "community-test-account"

func newTestConsole(t *testing.T, dir string) *consoleTest {
	c := openTestConsole(t, dir)
	if state, err := c.srv.loginState(); err != nil {
		t.Fatal(err)
	} else if !state.HasAccounts {
		c.admin = c.readSession(c.call("", "setup", c.beginSetup(fixturePassword), 200))
	} else {
		c.admin = c.login(map[string]string{"name": "admin", "password": fixturePassword})
	}
	return c
}

func openTestConsole(t *testing.T, dir string) *consoleTest {
	e, err := engine.NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	a, err := edge.OpenWithEngine(dir, e)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	token := secret()
	local := edge.LocalContext{App: a, Engine: e, Directory: dir, Business: "127.0.0.1:8880", Management: "127.0.0.1:9080", Token: token, API: a.Admin(token, nil)}
	s, closeFn, err := openServer(context.Background(), local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	return &consoleTest{t, s.routes(http.NotFoundHandler()), local, "", s}
}

func (c *consoleTest) call(auth, path string, body any, status int) []byte {
	c.t.Helper()
	return c.callLanguage(auth, path, body, status, "")
}
func (c *consoleTest) callLanguage(auth, path string, body any, status int, language string) []byte {
	c.t.Helper()
	method := "GET"
	var b bytes.Buffer
	if body != nil {
		method = "POST"
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			c.t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, "/local/"+path, &b)
	if language != "" {
		r.Header.Set("Accept-Language", language)
	}
	r.Header.Set("Content-Type", "application/json")
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != status {
		c.t.Fatalf("%s expected %d got %d: %s", path, status, w.Code, w.Body)
	}
	return w.Body.Bytes()
}
func (c *consoleTest) login(body any) string {
	c.t.Helper()
	return c.readSession(c.call("", "login", body, 200))
}
func (c *consoleTest) readSession(data []byte) string {
	c.t.Helper()
	var v struct{ Session string }
	if json.Unmarshal(data, &v) != nil || v.Session == "" {
		c.t.Fatal("no session")
	}
	return v.Session
}
func TestRolesAndSessionRevocation(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.Token, "status", nil, 401)
	q := map[string]string{"action": "add", "name": "viewer", "password": "random-long-local-password", "role": "monitor"}
	c.call(c.admin, "user", q, 200)
	creds := map[string]string{"name": q["name"], "password": q["password"]}
	viewer := c.login(creds)
	for _, s := range []string{"users", "ai"} {
		c.call(viewer, s, nil, 403)
	}
	for _, s := range []string{"user", "ai", "admission", "rule", "discover", "review", "ask", "patrol"} {
		c.call(viewer, s, struct{}{}, 403)
	}
	for _, s := range []string{"status", "events", "patrol"} {
		c.call(viewer, s, nil, 200)
	}
	if bytes.Contains(c.call(viewer, "rules", nil, 200), []byte("schema:")) {
		t.Error("rule source exposed")
	}
	c.call(viewer, "test", fixture{Format: "text", Input: "sample"}, 200)
	q["action"] = "update"
	q["role"] = "admin"
	delete(q, "password")
	c.call(c.admin, "user", q, 200)
	c.call(viewer, "events", nil, 401)
	upgraded := c.login(creds)
	c.call(upgraded, "users", nil, 200)
	q["action"] = "remove"
	c.call(upgraded, "user", q, 400)
	c.call(c.admin, "user", q, 200)
	c.call(upgraded, "status", nil, 401)
	c.call(c.admin, "logout", struct{}{}, 200)
	c.call(c.admin, "users", nil, 401)
}
func TestGatewayAndIsolatedDecoy(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	const site = "docs.localhost"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != site {
			t.Errorf("unexpected host %s", r.Host)
		}
		if r.URL.Path == "/.well-known/firebreak-decoy/unused" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()
	q := change{Action: "probe", Domain: site, Origin: origin.URL, Mode: "waf"}
	c.call(c.admin, "admission", q, 200)
	if c.App.Current().Site != "" {
		t.Error("probe changed configuration")
	}
	q.Action = "manual"
	c.call(c.admin, "admission", q, 400)
	q.Confirm = true
	c.call(c.admin, "admission", q, 200)
	c.call(c.admin, "admission", q, 400)
	q.Revision = 1
	q.Domain = "other.localhost"
	c.call(c.admin, "admission", q, 400)
	q.Domain = site
	q.DecoyPath = "/.well-known/firebreak-decoy/occupied"
	c.call(c.admin, "admission", q, 400)
	q.DecoyPath = "/.well-known/firebreak-decoy/unused"
	c.call(c.admin, "admission", q, 200)
	for _, path := range []string{"/", q.DecoyPath} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = site
		c.App.ServeHTTP(w, req)
		if w.Code != 200 || path == "/" && w.Body.String() != "origin" || path == q.DecoyPath && !strings.Contains(w.Body.String(), "maintenance") {
			t.Fatalf("unexpected response: %s", w.Body)
		}
	}
	c.call(c.admin, "admission", change{Action: "detach", Domain: site, Revision: 2, Confirm: true}, 200)
	c.call(c.admin, "admission", change{Action: "manual", Domain: site, Mode: "honeypot", Revision: 3, Confirm: true}, 200)
	r := httptest.NewRequest("POST", "/", strings.NewReader("private-content"))
	r.Host = site
	w := httptest.NewRecorder()
	c.App.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Error("expected isolated response")
	}
	deadline := time.Now().Add(time.Second * 2)
	for {
		events := string(c.call(c.admin, "events", nil, 200))
		if strings.Contains(events, "private-content") || strings.Contains(events, site) {
			t.Fatal("unsanitized journal")
		}
		if strings.Contains(events, "isolated") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no decoy events")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

const ruleSource = `schema: firebreak-tpl/v1
id: local-docs
meta:
  name: 文档预览
  severity: medium
  priority: 100
request:
  matchers:
    - type: regex
      part: path
      regex: ['^/docs/preview$']
mitigation:
  action: observe
  mode: observe
`

func TestLocalRulesAndOfflineExercise(t *testing.T) {
	dir := t.TempDir()
	t.Run("install", func(t *testing.T) {
		c := newTestConsole(t, dir)
		q := ruleEdit{Action: "validate", Generation: 1, Source: ruleSource, Enabled: true}
		c.call(c.admin, "rule", q, 200)
		q.Action = "save"
		c.call(c.admin, "rule", q, 200)
		c.call(c.admin, "rule", q, 400)
	})
	c := newTestConsole(t, dir)
	before := c.Engine.Report()
	if before.Generation != 2 || len(before.Rules) != 1 || before.Rules[0].ID != "local-docs" {
		t.Fatal("rule not restored")
	}
	run := func() bool {
		v := c.call(c.admin, "test", fixture{"http", "GET /docs/preview HTTP/1.1\nHost: invalid.test\n\n"}, 200)
		if policy.SecVecHTTPEnabled && bytes.Contains(v, []byte(`"observation":null`)) {
			t.Error("missing HTTP verdict")
		}
		return bytes.Contains(v, []byte("local-docs"))
	}
	if !run() {
		t.Fatal("rule not exercised")
	}
	after := c.Engine.Report()
	if after.Observed != before.Observed || after.Inspected != before.Inspected || c.App.Status().Stats.Requests != 0 {
		t.Error("offline test affected live stats")
	}
	c.call(c.admin, "rule", ruleEdit{Action: "remove", ID: "local-docs", Generation: 2}, 200)
	if run() {
		t.Error("retired rule still applied")
	}
	if r := c.Engine.Report(); len(r.Rules) != 0 || r.SecVec == nil || !r.SecVec.Enabled {
		t.Error("removing the last template must leave only SecVec")
	}
}
func TestLocalAssistantAndPatrol(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: "private.localhost", Mode: "honeypot", Confirm: true}, 200)
	c.call(c.admin, "patrol", struct{}{}, 400)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer local-model-key" || !strings.Contains(string(raw), "当前本机概况") || bytes.Contains(raw, []byte("private.localhost")) {
			t.Error("bad model context or credential")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: "+`{"choices":[{"delta":{"content":"已核对本机汇总。"},"finish_reason":"stop"}]}`+"\n\ndata: "+`{"usage":{"total_tokens":42}}`+"\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	cfg := aiSettings{BaseURL: gateway.URL + "/v1", Model: "local-test", Key: "local-model-key", NativeTools: true}
	c.call(c.admin, "ai", cfg, 200)
	response := string(c.call(c.admin, "ai", nil, 200))
	if strings.Contains(response, cfg.Key) || !strings.Contains(response, `"hasKey":true`) {
		t.Fatal("credential disclosure or loss")
	}
	cfg.Key = ""
	c.call(c.admin, "ai", cfg, 200)
	cfg.BaseURL += "/other"
	c.call(c.admin, "ai", cfg, 400)
	reply := c.call(c.admin, "ask", map[string]any{"messages": []map[string]string{{"role": "user", "content": "检查概况"}}}, 200)
	if !strings.Contains(string(reply), "已核对") {
		t.Errorf("assistant reply: %s", reply)
	}
	c.call(c.admin, "patrol", struct{}{}, 200)
	var reports []report
	json.Unmarshal(c.call(c.admin, "patrol", nil, 200), &reports)
	if len(reports) != 1 || !reports[0].OK || reports[0].Tokens != 42 {
		t.Errorf("reports %+v", reports)
	}
	c.call(c.admin, "ai", aiSettings{Remove: true}, 200)
	c.call(c.admin, "patrol", struct{}{}, 400)
}

func TestTrafficWindowNeverCombinesSites(t *testing.T) {
	var w trafficWindow
	w.add("A", interval{100, 10, 1})
	w.add("A", interval{115, 13, 2})
	got := w.read("A")
	if len(got) != 1 || got[0].Requests != 3 || got[0].Blocked != 1 || w.read("B") != nil {
		t.Fatal(got)
	}
	for _, p := range []interval{{130, 1, 0}, {190, 2, 0}} {
		w.add("A", p)
		if len(w.read("A")) != 0 {
			t.Fatal("counter reset or idle gap counted")
		}
	}
	w.add("B", interval{205, 50, 10})
	if len(w.read("B")) != 0 {
		t.Fatal("new site inherited traffic")
	}
}

func TestManagedDecoyOnlyCoversVacantPathsOnOnePlan(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "docs.localhost" {
			t.Error("original virtual host lost")
		}
		if r.URL.Path == "/.well-known/firebreak-decoy/docs" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(200)
	}))
	defer origin.Close()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "decoy-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE reserved_path(id INTEGER PRIMARY KEY,plan TEXT,path TEXT)"); err != nil {
		t.Fatal(err)
	}
	var d, restored managedDecoys
	if err = d.init(db); err != nil {
		t.Fatal(err)
	}
	defer d.stop()
	p := &gateway.Plan{ID: "A", State: "active", Domain: "docs.localhost", Entries: []gateway.Entry{{BackendPort: origin.Listener.Addr().(*net.TCPAddr).Port}}}
	const path = "/.well-known/firebreak-decoy/docs"
	ctx := context.Background()
	if err = d.set(ctx, p, path); err != nil {
		t.Fatal(err)
	}
	if err = d.set(ctx, p, path+"-taken"); err == nil {
		t.Fatal("accepted active path")
	}
	if err = d.set(ctx, p, "/docs"); err == nil {
		t.Fatal("accepted non-reserved path")
	}
	if err = restored.init(db); err != nil || restored.current(p) != path {
		t.Fatalf("restore: %v", err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", path, nil)
	if restored.serve("B", "127.0.0.1", w, r) || restored.serve("A", "127.0.0.1", w, httptest.NewRequest("GET", path+"2", nil)) {
		t.Fatal("decoy escaped its scope")
	}
	if !restored.serve("A", "127.0.0.1", w, r) || w.Code != 200 {
		t.Fatal("missing decoy")
	}
	restored.stop()
	restored.writer()
	var raw string
	if err = db.QueryRow("SELECT data FROM decoy_events").Scan(&raw); err != nil || strings.Contains(raw, "127.0.0.1") || !strings.Contains(raw, "isolated") {
		t.Fatal("missing or unsafe event")
	}
	if err = restored.set(ctx, p, ""); err != nil || restored.serve("A", "127.0.0.1", w, r) {
		t.Fatal("retired path still active")
	}
}

func TestAssistantRequestLanguage(t *testing.T) {
	t.Setenv("FIREBREAK_LANG", "zh-CN")
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: "private.localhost", Mode: "honeypot", Confirm: true}, 200)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Contains(body, []byte("Respond in concise English")) ||
			!bytes.Contains(body, []byte("Local summary: Connection=")) ||
			bytes.Contains(body, []byte("private.localhost")) ||
			bytes.Contains(body, []byte("en-GB")) {
			t.Error("expected English instructions and aggregate counters only")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Summary checked.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer gateway.Close()
	c.call(c.admin, "ai", aiSettings{BaseURL: gateway.URL + "/v1", Model: "local-test", NativeTools: true}, 200)
	for _, path := range []string{"ask", "patrol"} {
		var input any = struct{}{}
		if path == "ask" {
			input = map[string]any{"messages": []map[string]string{{"role": "user", "content": "Check the summary."}}}
		}
		reply := c.callLanguage(c.admin, path, input, 200, "en-GB")
		if !bytes.Contains(reply, []byte("Summary checked.")) {
			t.Errorf("missing assistant response for %s", path)
		}
	}
}
