package community

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gateway "github.com/yaklang/firebreak/internal/admission"
)

const controlSite = "shield.localhost"
const trapPrefix = "/.well-known/firebreak-decoy/"

func exerciseEntry(c *consoleTest, method, path, ip, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = controlSite
	r.RemoteAddr = ip + ":2345"
	r.Header.Set("X-Forwarded-For", "192.0.2.203")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c.App.ServeHTTP(w, r)
	return w
}

func TestConsoleMountsAndLocalEvidence(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == trapPrefix+"taken" {
			fmt.Fprint(w, "origin")
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	dir := t.TempDir()
	t.Run("mount", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Mode: "waf", Domain: controlSite, Origin: origin.URL, Confirm: true}, 200)
		q := mountEdit{Action: "mount", Revision: 1, Site: controlSite, Kind: "docs", Path: trapPrefix + "taken", Confirm: true}
		c.call(c.admin, "mount", q, 400)
		q.Path = "/"
		c.call(c.admin, "mount", q, 400)
		for i, kind := range []string{"docs", "api", "health", "docs"} {
			q.Path = trapPrefix + fmt.Sprint(i)
			q.Kind = kind
			if i == 3 {
				c.call(c.admin, "mount", q, 400)
				break
			}
			c.call(c.admin, "mount", q, 200)
			c.call(c.admin, "mount", q, 400)
		}
		if len(c.srv.decoys.list(c.App.Current(), nil)) != 3 {
			t.Fatal("invalid count")
		}
		c.call(c.admin, "admission", change{Action: "manual", Mode: "waf", Domain: controlSite, Origin: origin.URL, Revision: 1, Confirm: true}, 200)
	})
	c := newTestConsole(t, dir)
	for i, want := range []string{"maintenance", "openapi", "UP"} {
		res := exerciseEntry(c, "GET", trapPrefix+fmt.Sprint(i), "192.0.2.7", "")
		if res.Code != 200 || !strings.Contains(res.Body.String(), want) {
			t.Fatal(i, res)
		}
	}
	res := exerciseEntry(c, "POST", trapPrefix+"0?token=PRIVATE", "192.0.2.7", `{"password":"PRIVATE","misc":"do-not-log"}`)
	if res.Code != 405 {
		t.Fatal(res)
	}
	if exerciseEntry(c, "GET", "/", "192.0.2.7", "").Body.String() != "origin" {
		t.Fatal("business path taken over")
	}
	var got capturePage
	q := captureQuery{Site: controlSite}
	deadline := time.Now().Add(3 * time.Second)
	for {
		body := c.call(c.admin, "captures", q, 200)
		if bytes.Contains(body, []byte("PRIVATE")) || bytes.Contains(body, []byte("do-not-log")) || json.Unmarshal(body, &got) != nil {
			t.Fatal("private input persisted")
		}
		if got.Total == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing captures", got)
		}
		time.Sleep(40 * time.Millisecond)
	}
	first := got.Rows[0]
	if first.IP != "192.0.2.7" || first.Code != 405 || len(first.Signals) != 2 || got.Important != 1 || first.Session == "" || first.Session != got.Rows[3].Session {
		t.Fatalf("timeline: %+v", got)
	}
	var mounts map[string]struct {
		Count int
		Last  *trapCapture
	}
	if json.Unmarshal(c.call(c.admin, "mounts", nil, 200), &mounts) != nil || mounts[trapPrefix+"0"].Count != 2 || mounts[trapPrefix+"0"].Last == nil || mounts[trapPrefix+"0"].Last.Code != 405 {
		t.Fatal("mount verification", mounts)
	}
	if json.Unmarshal(c.call(c.admin, "captures", captureQuery{Site: controlSite, MountPath: trapPrefix + "1"}, 200), &got) != nil || got.Total != 1 || got.Rows[0].Kind != "api" {
		t.Fatal("mount filter")
	}
	q.Important = true
	if json.Unmarshal(c.call(c.admin, "captures", q, 200), &got) != nil || got.Total != 1 {
		t.Fatal("important filter")
	}
	raw := c.call(c.admin, "events", nil, 200)
	if bytes.Contains(raw, []byte("192.0.2.7")) || bytes.Contains(raw, []byte("PRIVATE")) || bytes.Contains(raw, []byte(trapPrefix)) {
		t.Fatal("shared journal leaks capture data")
	}
	old := c.srv.decoys.list(c.App.Current(), nil)[1]
	remove := mountEdit{Action: "unmount", Revision: 2, Site: controlSite, Path: old.Path, Kind: old.Kind, Created: old.Created, Confirm: true}
	c.call(c.admin, "mount", remove, 200)
	c.call(c.admin, "mount", remove, 400)
	if exerciseEntry(c, "GET", old.Path, "192.0.2.7", "").Code != 404 || exerciseEntry(c, "GET", trapPrefix+"2", "192.0.2.7", "").Code != 200 {
		t.Fatal("unmount changed other paths")
	}
}

func TestLocalIPControlAndRetention(t *testing.T) {
	dir := t.TempDir()
	q := accessEdit{Site: controlSite, Kind: "deny", Action: "add", Source: "trap", Minutes: 30, Address: "192.0.2.0/24", Confirm: true}
	t.Run("isolation", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
		c.call(c.admin, "user", map[string]string{"name": "viewer", "password": fixturePassword, "role": "monitor", "action": "add"}, 200)
		viewer := c.login(map[string]string{"name": "viewer", "password": fixturePassword})
		c.call(viewer, "access", q, 403)
		c.call(viewer, "mount", mountEdit{}, 403)
		c.call(viewer, "captures", captureQuery{Site: controlSite}, 200)
		c.call(c.admin, "access", q, 200)
		c.call(c.admin, "access", q, 400)
		c.call(viewer, "access", nil, 200)
		allow := q
		allow.Kind = "allow"
		for _, s := range []string{"192.0.2.7", "0.0.0.0/0", "bad", "10.0.0.1/24"} {
			allow.Address = s
			c.call(c.admin, "access", allow, 400)
		}
		allow.Address = "2001:db8::/32"
		c.call(c.admin, "access", allow, 200)
		if deny, pass := c.srv.access.decide(controlSite, "2001:db8::1"); deny || !pass {
			t.Fatal("ipv6 whitelist not applied")
		}
		if deny, _ := c.srv.access.decide("other.localhost", "192.0.2.7"); deny {
			t.Fatal("cross-site deny")
		}
	})
	c := newTestConsole(t, dir)
	if exerciseEntry(c, "GET", "/", "192.0.2.7", "").Code != 403 || exerciseEntry(c, "GET", "/", "203.0.113.7", "").Code != 200 {
		t.Fatal("scope, spoofed header or restoration")
	}
	if !bytes.Contains(c.call(c.admin, "access?ip=192.0.2.7", nil, 200), []byte("192.0.2.0/24")) {
		t.Fatal("missing covering prefix")
	}
	var state struct{ Rules []accessRule }
	if json.Unmarshal(c.call(c.admin, "access", nil, 200), &state) != nil || len(state.Rules) != 2 || state.Rules[1].Hits != 1 {
		t.Fatal(state)
	}
	id := state.Rules[1].ID
	now := time.Now()
	if _, err := c.srv.db.Exec("UPDATE ip_access SET expires=? WHERE id=?", now.Unix()-1, id); err != nil {
		t.Fatal(err)
	}
	if err := c.srv.activateAccess(controlSite); err != nil {
		t.Fatal(err)
	}
	if exerciseEntry(c, "GET", "/", "192.0.2.7", "").Code != 200 {
		t.Fatal("expired rule blocked")
	}
	c.call(c.admin, "access", accessEdit{Site: controlSite, Action: "renew", ID: id, Confirm: true, Minutes: 60}, 200)
	if exerciseEntry(c, "GET", "/", "192.0.2.7", "").Code != 403 {
		t.Fatal("renewal failed")
	}
	c.call(c.admin, "access", accessEdit{Site: controlSite, Action: "remove", ID: state.Rules[0].ID, Confirm: true}, 200)
	if err := c.srv.pruneAccess(now.Add(30 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.srv.activateAccess(controlSite); err != nil || len(c.srv.access.state.Load().entries) != 1 {
		t.Fatal("premature deletion")
	}
	if err := c.srv.pruneAccess(now.Add(31 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.srv.activateAccess(controlSite); err != nil || len(c.srv.access.state.Load().entries) != 0 {
		t.Fatal("expired record retained")
	}
}

func TestNginxMultipleReservedPaths(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	d := &c.srv.decoys
	paths := []mount{{Path: trapPrefix + "a", Kind: "health"}, {Path: trapPrefix + "b", Kind: "docs"}}
	if err := d.save(context.Background(), "nginx", controlSite, paths); err != nil {
		t.Fatal(err)
	}
	if len(d.list(c.App.Current(), &gateway.Plan{ID: "nginx", State: "active"})) != 2 {
		t.Fatal("nginx mount state")
	}
	for _, path := range paths {
		r := httptest.NewRequest("GET", path.Path, nil)
		if d.serve("wrong", "192.0.2.7", httptest.NewRecorder(), r) || !d.serve("nginx", "192.0.2.7", httptest.NewRecorder(), r) {
			t.Fatal("nginx mount routing")
		}
	}
}
