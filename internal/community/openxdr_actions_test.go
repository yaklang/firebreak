package community

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func configureExecutor(t *testing.T, endpoint string) (ed25519.PrivateKey, xdrAction) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	t.Setenv("FIREBREAK_OPENXDR_URL", endpoint)
	t.Setenv("FIREBREAK_OPENXDR_ACTIONS", "1")
	t.Setenv("FIREBREAK_OPENXDR_ACTION_KEY", base64.StdEncoding.EncodeToString(pub))
	t.Setenv("FIREBREAK_OPENXDR_EXECUTOR_ID", id)
	t.Setenv("FIREBREAK_OPENXDR_DIRECT_CLIENTS", "1")
	file := filepath.Join(t.TempDir(), "token")
	if err = os.WriteFile(file, []byte("actions-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIREBREAK_OPENXDR_ACTIONS_TOKEN_FILE", file)
	now := time.Now().UTC().Truncate(time.Second)
	return key, xdrAction{ID: uuid.NewString(), V: 1, Executor: id, Group: uuid.NewString(), Action: "block_address", Address: "8.8.8.8", Reason: "test",
		IssuedAt: now.Format(time.RFC3339), ClaimBy: now.Add(5 * time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(4*time.Hour + 7*time.Second).Format(time.RFC3339)}
}

func signFixture(key ed25519.PrivateKey, a xdrAction) xdrEnvelope {
	raw, _ := json.MarshalIndent(a, "", "  ")
	sig := ed25519.Sign(key, append([]byte("openxdr-action-v1\x00"), raw...))
	return xdrEnvelope{Payload: base64.StdEncoding.EncodeToString(raw), Signature: base64.StdEncoding.EncodeToString(sig)}
}

func waitXDR(t *testing.T, ready func() bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(until) {
			t.Fatal("timed out waiting for OpenXDR")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOpenXDRExecutorRestart(t *testing.T) {
	dir := t.TempDir()
	t.Run("site", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	})
	var first, accept atomic.Bool
	var good, bad xdrEnvelope
	var action xdrAction
	posted := make(chan []byte, 16)
	remote := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer actions-test" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong method, token or content type")
			w.WriteHeader(403)
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/integration/v1/actions/claim":
			if string(body) != `{"wait":10}` {
				t.Errorf("claim: %s", body)
			}
			if first.CompareAndSwap(false, true) {
				jsonOut(w, 200, map[string]any{"actions": []xdrEnvelope{bad, good}})
			} else {
				jsonOut(w, 200, map[string]any{"actions": []xdrEnvelope{}})
			}
		case "/api/integration/v1/actions/" + action.ID + "/receipt":
			if !accept.Load() {
				w.WriteHeader(503)
			}
			posted <- body
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	key, a := configureExecutor(t, "http://"+remote.Listener.Addr().String())
	action = a
	good = signFixture(key, a)
	a.ID = uuid.NewString()
	bad = signFixture(key, a)
	bad.Signature = good.Signature
	remote.Start()
	defer remote.Close()
	var original []byte
	t.Run("offline receipt", func(t *testing.T) {
		c := newTestConsole(t, dir)
		waitXDR(t, func() bool { return len(posted) > 0 })
		original = <-posted
		var r xdrReceipt
		if json.Unmarshal(original, &r) != nil || r != (xdrReceipt{Outcome: "succeeded", Code: "applied", ExpiresAt: action.ExpiresAt}) {
			t.Fatalf("receipt %s", original)
		}
		status := c.call(c.admin, "status", nil, 200)
		if bytes.Contains(status, []byte("actions-test")) || !bytes.Contains(status, []byte(`"signatureErrors":1`)) {
			t.Fatal("unexpected status")
		}
		if exerciseEntry(c, "GET", "/", action.Address, "").Code != 403 || exerciseEntry(c, "GET", "/", "8.8.4.4", "").Code != 200 {
			t.Fatal("wrong client blocked")
		}
		var n int
		if err := c.srv.db.QueryRow("SELECT count(*) FROM xdr_actions").Scan(&n); err != nil || n != 1 {
			t.Fatal("invalid signature got a receipt")
		}
	})
	accept.Store(true)
	t.Run("retry", func(t *testing.T) {
		c := newTestConsole(t, dir)
		waitXDR(t, func() bool { return c.srv.actionStatus()["pending"] == 0 })
		if len(posted) == 0 || !bytes.Equal(original, <-posted) {
			t.Fatal("lost or changed receipt")
		}
		e, ok := c.srv.access.match(controlSite, action.Address)
		var ruleID string
		if err := c.srv.db.QueryRow("SELECT rule_id FROM xdr_actions WHERE executor=? AND id=?", action.Executor, action.ID).Scan(&ruleID); err != nil {
			t.Fatal(err)
		}
		if !ok || e.rule.ID != ruleID || e.rule.Source != "openxdr" || time.Unix(e.rule.Expires, 0).UTC().Format(time.RFC3339) != action.ExpiresAt {
			t.Fatal("lost block or changed expiry")
		}
		c.call(c.admin, "access", accessEdit{Action: "remove", Site: controlSite, ID: e.rule.ID, Confirm: true}, 200)
	})
	first.Store(false)
	t.Run("replay", func(t *testing.T) {
		c := newTestConsole(t, dir)
		waitXDR(t, func() bool { return len(posted) > 0 })
		if !bytes.Equal(original, <-posted) || exerciseEntry(c, "GET", "/", action.Address, "").Code != 200 {
			t.Fatal("replay changed the result or recreated a locally removed rule")
		}
	})
}

func TestOpenXDRActionPolicy(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	s := c.srv
	key, a := configureExecutor(t, "http://127.0.0.1")
	t.Setenv("FIREBREAK_OPENXDR_DIRECT_CLIENTS", "")
	if err := s.openExecutor(nil); err != nil {
		t.Fatal(err)
	}
	if _, fault := s.executor.verify(xdrEnvelope{Payload: "!", Signature: "!"}); fault != "signature" {
		t.Fatal("parsed unsigned input")
	}
	if _, fault := s.executor.verify(signFixture(key, a)); fault != "" {
		t.Fatal(fault)
	}
	run := func(site string, task xdrAction, skew bool, code string) xdrReceipt {
		t.Helper()
		if err := s.executeAction(context.Background(), site, task, skew); err != nil {
			t.Fatal(err)
		}
		var body []byte
		var r xdrReceipt
		if err := s.db.QueryRow("SELECT receipt FROM xdr_actions WHERE id=?", task.ID).Scan(&body); err != nil || json.Unmarshal(body, &r) != nil || r.Code != code {
			t.Fatalf("want %s, got %s (%v)", code, body, err)
		}
		return r
	}
	fresh := func() xdrAction { task := a; task.ID = uuid.NewString(); return task }
	run("", fresh(), false, "no_site")
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	run("other.test", fresh(), false, "no_site")
	run(controlSite, fresh(), false, "proxy_not_confirmed")
	s.executor.direct = true
	run(controlSite, fresh(), true, "expired")
	for _, ip := range []string{"127.0.0.1", "100.64.0.1", "8.8.8.8/32", "::ffff:8.8.8.8", "fe80::1", "fc00::1", "2606:4700:4700:0:0:0:0:1111", "8.8.8.8%lo0"} {
		task := fresh()
		task.Address = ip
		run(controlSite, task, false, "internal")
	}
	task := fresh()
	task.Executor = uuid.NewString()
	task.V, task.Action = 2, "unknown"
	run(controlSite, task, false, "wrong_executor")
	task = fresh()
	task.V = 2
	run(controlSite, task, false, "unsupported")
	task = fresh()
	task.Action = "other"
	run(controlSite, task, false, "unsupported")
	task = fresh()
	task.ClaimBy = time.Now().Add(-time.Minute).Format(time.RFC3339)
	run(controlSite, task, false, "expired")
	task = fresh()
	task.IssuedAt = time.Now().Add(time.Minute).Format(time.RFC3339)
	run(controlSite, task, false, "expired")
	for _, end := range []time.Time{time.Now().Add(-time.Second), time.Now().Add(25 * time.Hour)} {
		task = fresh()
		task.ExpiresAt = end.Format(time.RFC3339)
		run(controlSite, task, false, "expired")
	}
	edit := accessEdit{Site: controlSite, Kind: "allow", Address: "8.8.8.0/24", Action: "add", Confirm: true}
	c.call(c.admin, "access", edit, 200)
	run(controlSite, fresh(), false, "allowlisted")
	edit.Kind, edit.Address = "deny", "9.9.9.0/24"
	c.call(c.admin, "access", edit, 200)
	task = fresh()
	task.Address = "9.9.9.9"
	if r := run(controlSite, task, false, "already_blocked"); r.ExpiresAt != "" {
		t.Fatal("permanent rule gained expiry")
	}
	unblock := func(b xdrAction) xdrAction {
		b.ID, b.Blocks, b.Action, b.ExpiresAt = uuid.NewString(), b.ID, "unblock_address", ""
		return b
	}
	run(controlSite, unblock(task), false, "already_absent")
	a.Address = "2606:4700:4700::1111"
	run(controlSite, a, false, "applied")
	if r := run(controlSite, fresh(), false, "already_blocked"); r.ExpiresAt != a.ExpiresAt {
		t.Fatal(r)
	}
	task = unblock(a)
	task.Group = uuid.NewString()
	run(controlSite, task, false, "already_absent")
	s.executor.direct = false
	release := unblock(a)
	release.IssuedAt = time.Now().Add(time.Hour).Format(time.RFC3339)
	release.ClaimBy = time.Now().Add(-time.Hour).Format(time.RFC3339)
	run(controlSite, release, true, "removed")
	run(controlSite, unblock(a), false, "already_absent")
	if _, ok := s.access.match(controlSite, a.Address); ok {
		t.Fatal("unblock failed")
	}
	s.executor.direct = true
	task = fresh()
	run(controlSite, task, false, "applied")
	original, _ := s.access.match(controlSite, task.Address)
	c.call(c.admin, "access", accessEdit{Site: controlSite, Action: "renew", ID: original.rule.ID, Minutes: 60, Confirm: true}, 200)
	run(controlSite, unblock(task), false, "already_absent")
	if e, ok := s.access.match(controlSite, task.Address); !ok || e.rule.Source != "manual" || e.rule.ID == original.rule.ID {
		t.Fatal("renewal did not detach ownership")
	}
}

func TestOpenXDRActionAtomicityAndExpiry(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	s := c.srv
	_, a := configureExecutor(t, "http://127.0.0.1")
	if err := s.openExecutor(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER interrupt BEFORE INSERT ON xdr_actions BEGIN SELECT RAISE(ABORT,'interrupt'); END`); err != nil {
		t.Fatal(err)
	}
	if s.executeAction(context.Background(), controlSite, a, false) == nil {
		t.Fatal("expected rollback")
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM ip_access").Scan(&n); err != nil || n != 0 || exerciseEntry(c, "GET", "/", a.Address, "").Code != 200 {
		t.Fatal("partial write")
	}
	if _, err := s.db.Exec("DROP TRIGGER interrupt"); err != nil {
		t.Fatal(err)
	}
	a.ExpiresAt = time.Now().Add(2 * time.Second).Format(time.RFC3339)
	if err := s.executeAction(context.Background(), controlSite, a, false); err != nil {
		t.Fatal(err)
	}
	if exerciseEntry(c, "GET", "/", a.Address, "").Code != 403 {
		t.Fatal("missing block")
	}
	if deny, _ := s.access.decide("other.test", a.Address); deny {
		t.Fatal("wrong site")
	}
	waitXDR(t, func() bool { _, active := s.access.match(controlSite, a.Address); return !active })
	if exerciseEntry(c, "GET", "/", a.Address, "").Code != 200 {
		t.Fatal("expired block still enforced")
	}
}

func TestOpenXDRExecutorConfig(t *testing.T) {
	c := openTestConsole(t, t.TempDir())
	s := c.srv
	_, a := configureExecutor(t, "http://127.0.0.1")
	t.Setenv("FIREBREAK_OPENXDR_EXECUTOR_ID", " "+a.Executor+"\n")
	t.Setenv("FIREBREAK_OPENXDR_ACTION_KEY", "\t"+os.Getenv("FIREBREAK_OPENXDR_ACTION_KEY")+" ")
	if err := s.openExecutor(&xdrExport{token: "actions-test"}); err == nil {
		t.Fatal("accepted shared events and action token")
	}
	s.LocalProxy = true
	if err := s.openExecutor(nil); err != nil || s.executor.direct {
		t.Fatal("trusted proxied visitors as direct")
	}
	t.Setenv("FIREBREAK_OPENXDR_ACTION_KEY", "")
	if err := s.openExecutor(nil); err == nil {
		t.Fatal("missing pinned key")
	}
	t.Setenv("FIREBREAK_OPENXDR_ACTIONS", "0")
	if x, err := openXDR(t.TempDir()); err != nil || x != nil {
		t.Fatal("disabling actions activated export")
	}
}

func TestOpenXDRSiteSwitch(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	s := c.srv
	ctx := context.Background()
	_, a := configureExecutor(t, "http://127.0.0.1")
	if err := s.openExecutor(nil); err != nil {
		t.Fatal(err)
	}
	switchTo := func(site string) {
		t.Helper()
		if p := s.App.Current(); p.Site != "" {
			c.call(c.admin, "admission", change{Action: "detach", Revision: p.Revision, Domain: p.Site, Confirm: true}, 200)
		}
		c.call(c.admin, "admission", change{Action: "manual", Revision: s.App.Current().Revision, Domain: site, Mode: "honeypot", Confirm: true}, 200)
	}
	switchTo(controlSite)
	if err := s.executeAction(ctx, controlSite, a, false); err != nil {
		t.Fatal(err)
	}
	switchTo("other.test")
	late := a
	late.ID = uuid.NewString()
	if err := s.executeAction(ctx, controlSite, late, false); err != nil {
		t.Fatal(err)
	}
	if deny, _ := s.access.decide("other.test", a.Address); deny {
		t.Fatal("old rule or late claim applied to new site")
	}
	switchTo(controlSite)
	if exerciseEntry(c, "GET", "/", a.Address, "").Code != 403 {
		t.Fatal("lost original site's rule")
	}
	release := func(site string, b xdrAction) {
		t.Helper()
		b.Action, b.ID, b.Blocks, b.ExpiresAt = "unblock_address", uuid.NewString(), b.ID, ""
		if err := s.executeAction(ctx, site, b, false); err != nil {
			t.Fatal(err)
		}
	}
	switchTo("other.test")
	active := s.access.state.Load()
	release("other.test", a)
	if s.access.state.Load() != active {
		t.Fatal("republished unrelated site's view")
	}
	switchTo(controlSite)
	if exerciseEntry(c, "GET", "/", a.Address, "").Code != 200 {
		t.Fatal("release did not reach inactive site")
	}
	a.ID = uuid.NewString()
	if err := s.executeAction(ctx, controlSite, a, false); err != nil {
		t.Fatal(err)
	}
	c.call(c.admin, "admission", change{Action: "detach", Revision: s.App.Current().Revision, Domain: controlSite, Confirm: true}, 200)
	release("", a)
	switchTo(controlSite)
	if exerciseEntry(c, "GET", "/", a.Address, "").Code != 200 {
		t.Fatal("release failed with no active site")
	}
}

func TestOpenXDRBlockClockTolerance(t *testing.T) {
	_, a := configureExecutor(t, "http://127.0.0.1")
	s := server{executor: &xdrExecutor{id: a.Executor, direct: true}}
	s.access.state.Store(indexAccess(controlSite, nil))
	issued, err := time.Parse(time.RFC3339, a.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	a.ExpiresAt = issued.Add(24 * time.Hour).Format(time.RFC3339)
	r, added := s.decideAction(controlSite, a, false, issued.Add(-30*time.Second))
	if r.Code != "applied" || added == nil || r.ExpiresAt != a.ExpiresAt {
		t.Fatal("valid 24-hour block rejected", r)
	}
	a.ExpiresAt = issued.Add(24*time.Hour + time.Second).Format(time.RFC3339)
	if r, _ = s.decideAction(controlSite, a, false, issued); r.Code != "expired" {
		t.Fatal("extended the signed duration limit")
	}
}

func TestOpenXDRNewestAccessRule(t *testing.T) {
	prefix, err := accessPrefix("8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	newer := accessEntry{rule: accessRule{Kind: "allow"}, prefix: prefix}
	older := accessEntry{rule: accessRule{Kind: "deny", Expires: time.Now().Add(time.Hour).Unix()}, prefix: prefix}
	view := indexAccess(controlSite, []accessEntry{newer, older})
	if view.byPrefix[prefix].rule.Kind != "allow" {
		t.Fatal("older block replaced newer allow rule")
	}
}

func TestOpenXDRActionHistory(t *testing.T) {
	s := openTestConsole(t, t.TempDir()).srv
	ctx := context.Background()
	var code atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(code.Swap(200)))
	}))
	defer remote.Close()
	_, a := configureExecutor(t, remote.URL)
	if err := s.openExecutor(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO ip_access VALUES('rule',?,'deny',?,'','openxdr','OpenXDR',?,?);
 INSERT INTO xdr_actions VALUES(?,?,?,?,?,1,?,'rule')`, controlSite, a.Address, time.Now().Unix(), time.Now().Add(time.Hour).Unix(),
		a.ID, a.Executor, a.Group, controlSite, []byte(`{"code":"applied"}`), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	other := a
	other.Executor = uuid.NewString()
	s.executor.id = other.Executor
	if err := s.executeAction(ctx, "", other, false); err != nil {
		t.Fatal(err)
	}
	code.Store(200)
	if fault, _ := s.postReceipts(ctx); fault != "" {
		t.Fatal(fault)
	}
	s.executor.id = a.Executor
	if s.actionStatus()["pending"] != 1 {
		t.Fatal("same task ID on another executor marked this receipt sent")
	}
	release := a
	release.Action, release.ID, release.Blocks, release.ExpiresAt = "unblock_address", uuid.NewString(), a.ID, ""
	if err := s.executeAction(ctx, "", release, false); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM ip_access WHERE id='rule'").Scan(&count); err != nil || count != 0 {
		t.Fatal("release left the rule of its own block")
	}
	for _, status := range []int32{401, 403, 408, 429, 503} {
		code.Store(status)
		if fault, _ := s.postReceipts(ctx); fault == "" || s.actionStatus()["pending"] != 2 {
			t.Fatal("lost retryable receipt", status)
		}
	}
	code.Store(422)
	if fault, _ := s.postReceipts(ctx); fault != "" || s.actionStatus()["pending"] != 0 || s.actionStatus()["rejected"] != 1 {
		t.Fatal("permanent rejection blocked the next receipt", fault)
	}
	now := time.Now()
	if _, err := s.db.Exec("UPDATE xdr_actions SET created=? WHERE executor=?", now.Add(-31*24*time.Hour).Unix(), a.Executor); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO xdr_actions VALUES(?,?,?,?,?,1,?,NULL)", uuid.NewString(), a.Executor, a.Group, controlSite, []byte("{}"), now.Add(-31*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.pruneActions(now); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM xdr_actions").Scan(&count); err != nil || count != 2 || s.actionStatus()["pending"] != 1 || s.actionStatus()["rejected"] != 0 {
		t.Fatal("unexpected retention", count, err)
	}
}
