package community

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const sampleRouter = `honeypotRouter = func(token, req, w, report, ctx) {
    if req["password"] && req["method"] == "POST" {
        report({"kind":"credential","notes":"敏感表单"})
        w.WriteHeader(409)
        return
    }
    report({"kind":"custom","notes":"只读标记"})
    w.WriteHeader(200)
    w.Write("preview-01")
}`

func TestTrapCustomAndAutoBan(t *testing.T) {
	dir := t.TempDir()
	var id string
	path := trapPrefix + "preview"
	const client = "192.0.2.103"
	const sample = `{"password":"PRIVATE-SYNTHETIC"}`
	var mounted mount
	action := &trapPolicy{Minutes: 15, Signals: []string{"口令字段", "令牌字段"}}
	t.Run("admin", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
		edit := trapEdit{Action: "test", Source: sampleRouter, Trial: trapTrial{Method: "POST", Signals: []string{"口令字段"}}}
		c.call(c.admin, "user", map[string]string{"action": "add", "role": "monitor", "name": "viewer", "password": fixturePassword}, 200)
		viewer := c.login(map[string]string{"name": "viewer", "password": fixturePassword})
		c.call(viewer, "trap", edit, 403)
		if bytes.Contains(c.call(viewer, "traps", nil, 200), []byte("honeypotRouter")) {
			t.Fatal("source sent to monitor")
		}
		if b := c.call(c.admin, "trap", edit, 200); !bytes.Contains(b, []byte("敏感表单")) || !bytes.Contains(b, []byte("409")) {
			t.Fatal(string(b))
		}
		if len(c.srv.access.state.Load().entries) != 0 || len(c.srv.decoys.events) != 0 {
			t.Fatal("side effect in preview")
		}
		edit = trapEdit{Action: "save", Name: "预览接口", Source: sampleRouter, Confirm: true}
		var out struct{ ID string }
		if json.Unmarshal(c.call(c.admin, "trap", edit, 200), &out) != nil || !customTrapID.MatchString(out.ID) {
			t.Fatal(out)
		}
		id = out.ID
		c.call(c.admin, "trap", edit, 400)
		edit.ID = "docs"
		edit.Revision = 1
		c.call(c.admin, "trap", edit, 400)
		edit.ID = id
		edit.Description = "改动"
		c.call(c.admin, "trap", edit, 200)
		c.call(c.admin, "trap", edit, 400)
		edit.Revision = 2
		q := mountEdit{Action: "mount", Site: controlSite, Revision: 1, Path: path, Kind: id, Confirm: true, ScriptRevision: 1, Auto: action}
		c.call(c.admin, "mount", q, 400)
		q.ScriptRevision = 2
		c.call(c.admin, "mount", q, 200)
		c.call(c.admin, "trap", edit, 400)
		edit.Action = "remove"
		c.call(c.admin, "trap", edit, 400)
		mounted = c.srv.decoys.paths(manualKey(c.App.Current()))[0]
		if res := exerciseEntry(c, "GET", path, client, ""); res.Code != 200 || res.Body.String() != "preview-01" {
			t.Fatal(res)
		}
		// A masked signal without a 'credential' report cannot enforce a ban.
		for _, v := range []string{`{"username":"synthetic"}`, `{"token":"test"}`, `{"password":"   "}`, `{"password":false}`, `{"password":{}}`} {
			if res := exerciseEntry(c, "POST", path, client, v); res.Code != 200 {
				t.Fatal(res)
			}
		}
		if res := exerciseEntry(c, "POST", path, "127.0.0.1", sample); res.Code != 409 {
			t.Fatal("blocked loopback", res)
		}
		c.call(c.admin, "access", accessEdit{Action: "add", Site: controlSite, Address: "198.51.100.0/24", Kind: "allow", Confirm: true}, 200)
		if res := exerciseEntry(c, "POST", path, "198.51.100.12", sample); res.Code != 409 {
			t.Fatal("overrode whitelist", res)
		}
		if res := exerciseEntry(c, "POST", path, client, sample); res.Code != 403 {
			t.Fatal("missing immediate ban", res)
		}
		if res := exerciseEntry(c, "GET", "/", client, ""); res.Code != 403 {
			t.Fatal("next request was not blocked", res)
		}
		if res := exerciseEntry(c, "GET", "/", "192.0.2.203", ""); res.Code != 200 {
			t.Fatal("banned a spoofed header", res)
		}
		entries := c.srv.access.state.Load().entries
		var found bool
		for _, e := range entries {
			r := e.rule
			if r.Source == "trap-auto" && r.Expires-r.Created == 900 && r.Address == client {
				found = true
			}
		}
		if !found || len(entries) != 2 {
			t.Fatal(entries)
		}
	})
	c := newTestConsole(t, dir)
	if res := exerciseEntry(c, "GET", path, client, ""); res.Code != 403 {
		t.Fatal("lost rule on restart")
	}
	var page capturePage
	b := c.call(c.admin, "captures", captureQuery{Site: controlSite, Kind: id}, 200)
	if json.Unmarshal(b, &page) != nil || bytes.Contains(b, []byte("PRIVATE-SYNTHETIC")) || page.Total != 9 {
		t.Fatal(string(b))
	}
	if v := page.Rows[0]; v.Code != 403 || v.Disposition != "banned" || v.Expires == 0 || v.Reports[0].Notes != "敏感表单" || v.Reply == nil || *v.Reply != "Forbidden" || v.Name != "预览接口" || v.Revision != 2 {
		t.Fatal(v)
	}
	if page.Rows[1].Disposition != "allow" || page.Rows[2].Disposition != "local" {
		t.Fatal(page.Rows)
	}
	if res := exerciseEntry(c, "POST", path, "192.0.2.105", sample); res.Code != 403 {
		t.Fatal("lost policy on restart", res)
	}
	q := mountEdit{Action: "policy", Site: controlSite, Revision: 1, Path: path, Kind: id, Created: mounted.Created, Confirm: true}
	c.call(c.admin, "mount", q, 400)
	q.Previous = action
	c.call(c.admin, "mount", q, 200)
	if res := exerciseEntry(c, "POST", path, "192.0.2.106", sample); res.Code != 409 {
		t.Fatal("unexpected rule after disable", res)
	}
	q.Action = "unmount"
	c.call(c.admin, "mount", q, 200)
	c.call(c.admin, "trap", trapEdit{Action: "remove", ID: id, Revision: 2, Confirm: true}, 200)
	if b := c.call(c.admin, "captures", captureQuery{Site: controlSite, Kind: id}, 200); !bytes.Contains(b, []byte("预览接口")) {
		t.Fatal("lost historical script data")
	}
}

func TestTrapPerPathPolicy(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	q := mountEdit{Action: "policy", Site: controlSite, Revision: 1, Path: "/*", Kind: "docs", Confirm: true}
	for _, p := range []*trapPolicy{{Minutes: 0, Signals: []string{"认证头"}}, {Minutes: 1, Signals: []string{"any"}}, {Minutes: 1}} {
		q.Auto = p
		c.call(c.admin, "mount", q, 400)
	}
	q.Auto = &trapPolicy{Minutes: 1, Signals: []string{"令牌字段"}}
	c.call(c.admin, "mount", q, 200)
	c.call(c.admin, "mount", mountEdit{Action: "mount", Site: controlSite, Revision: 1, Path: trapPrefix + "off", Kind: "api", Confirm: true}, 200)
	ip := "203.0.113.9"
	for _, path := range []string{"/?token=+", "/?key=name", "/?password=synthetic", trapPrefix + "off?token=synthetic"} {
		if r := exerciseEntry(c, "GET", path, ip, ""); r.Code != 200 {
			t.Fatal(path, r)
		}
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res := exerciseEntry(c, "GET", "/?token=synthetic", ip, ""); res.Code != 403 {
				t.Errorf("expected immediate 403, got %d", res.Code)
			}
		}()
	}
	wg.Wait()
	if l := len(c.srv.access.state.Load().entries); l != 1 {
		t.Fatal("concurrent duplicate rules", l)
	}
	ctx := context.Background()
	p := &trapPolicy{Minutes: 1, Signals: []string{"认证头"}}
	if err := c.srv.decoys.save(ctx, "nginx-01", controlSite, []mount{{Path: trapPrefix + "cfg", Kind: "config", Auto: p, Created: time.Now().UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", trapPrefix+"cfg", strings.NewReader(""))
	r.Header.Set("Authorization", "synthetic")
	w := httptest.NewRecorder()
	if !c.srv.decoys.serve("nginx-01", "192.0.2.111", w, r) || w.Code != http.StatusForbidden {
		t.Fatal("managed routing", w)
	}
	if e, ok := c.srv.access.match(controlSite, "192.0.2.111"); !ok || e.rule.Source != "trap-auto" {
		t.Fatal("no automatic rule in managed path")
	}
}
