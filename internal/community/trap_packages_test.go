package community

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	hp "github.com/yaklang/firebreak/internal/honeypot"
)

func packageMount(t *testing.T, c *consoleTest, id, mode string) mountEdit {
	t.Helper()
	p, ok := c.srv.decoys.packageByID(packagePrefix + id)
	if !ok {
		t.Fatal(id)
	}
	return mountEdit{Site: controlSite, Revision: 1, Action: "mount", Path: p.Bundle.Router.BasePath, Kind: p.ID, Confirm: true, Bundle: &packageBinding{Hash: p.Bundle.Hash, Inject: true, Mode: mode}}
}
func TestPackageJourney(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/health", "/checkout/pay", "/occupied":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Etag", "origin")
			fmt.Fprint(w, "<main>Origin</main>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	var issued string
	const ip = "192.0.2.4"
	const other = "192.0.2.7"
	t.Run("live", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Origin: origin.URL, Mode: "waf", Confirm: true}, 200)
		q := packageMount(t, c, "service-atlas", "html-comment")
		q.Auto = &trapPolicy{Minutes: 15, Signals: []string{"口令字段"}}
		q.Bundle.Custom = []hp.DecoyRoute{{ID: "check", Name: "existing", Path: "/occupied"}}
		c.call(c.admin, "mount", q, 400)
		q.Bundle.Custom = nil
		c.call(c.admin, "mount", q, 200)
		c.call(c.admin, "mount", q, 400)
		if got := exerciseEntry(c, "GET", "/health", ip, ""); got.Body.String() != "<main>Origin</main>" || got.Header().Get("Etag") != "origin" {
			t.Fatal("exclusion", got)
		}
		res := exerciseEntry(c, "GET", "/", ip, "")
		issued = regexp.MustCompile("/[a-zA-Z0-9./_-]+/catalog").FindString(res.Body.String())
		if issued == "" || res.Header().Get("Etag") != "" || !strings.Contains(res.Header().Get("Cache-Control"), "no-store") || !strings.Contains(res.Body.String(), "Origin") {
			t.Fatal("issue", res)
		}
		if got := exerciseEntry(c, "GET", q.Path+"/invalid/login", ip, ""); got.Code != 404 {
			t.Fatal("bad link escaped")
		}
		if got := exerciseEntry(c, "GET", "/.well-known/service-atlas.txt", ip, ""); got.Code != 200 || !strings.Contains(got.Body.String(), "/catalog") {
			t.Fatal("direct", got)
		}
		if res := exerciseEntry(c, "POST", "/.well-known/service-atlas.txt", ip, "{}"); res.Code != 405 {
			t.Fatal("unsupported method reached the origin")
		}
		if len(c.srv.decoys.events) > 0 || c.srv.decoys.stored.Load() != 0 {
			t.Fatal("passive issue was counted")
		}
		if got := exerciseEntry(c, "GET", issued, ip, ""); got.Code != 200 || !strings.Contains(got.Body.String(), "openapi.json") {
			t.Fatal("index", got)
		}
		q2 := packageMount(t, c, "release-archive", "header")
		c.call(c.admin, "mount", q2, 200)
		if got := exerciseEntry(c, "GET", "/", ip, ""); !strings.Contains(got.Header().Get("X-Release-Index"), "/releases") {
			t.Fatal("header", got)
		}
		ref := strings.TrimSuffix(issued, "/catalog")
		if got := exerciseEntry(c, "GET", ref+"/openapi.json", other, ""); got.Code != 200 || !strings.Contains(got.Body.String(), "3.1.0") {
			t.Fatal("schema", got)
		}
		r := httptest.NewRequest("GET", "/login", nil)
		r.RemoteAddr = ip + ":4321"
		r.Host = controlSite
		r.Header.Set("X-Preview-Ref", ref)
		r.Header.Set("X-Firebreak-Real-IP", "203.0.113.2")
		w := httptest.NewRecorder()
		c.App.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "openapi.json") {
			t.Fatal("header trigger", w)
		}
		if got := exerciseEntry(c, "POST", ref+"/submit", other, "{\"password\":\"PRIVATE-SYNTHETIC\"}"); got.Code != 403 {
			t.Fatal("submission", got)
		}
		if got := exerciseEntry(c, "GET", "/", other, ""); got.Code != 403 {
			t.Fatal("expected immediate ban")
		}
		if got := exerciseEntry(c, "GET", "/", ip, ""); got.Code != 200 {
			t.Fatal("wrong ip blocked")
		}
	})
	c := newTestConsole(t, dir)
	if got := exerciseEntry(c, "GET", issued, ip, ""); got.Code != 404 {
		t.Fatal("restarted session")
	}
	if got := exerciseEntry(c, "GET", "/", ip, ""); !strings.Contains(got.Body.String(), "/catalog") {
		t.Fatal("did not restore", got)
	}
	var page capturePage
	raw := c.call(c.admin, "captures", captureQuery{Site: controlSite, Kind: packagePrefix + "service-atlas"}, 200)
	if err := json.Unmarshal(raw, &page); err != nil || page.Total != 4 || bytes.Contains(raw, []byte("PRIVATE-SYNTHETIC")) || bytes.Contains(raw, []byte(issued)) {
		t.Fatal(string(raw))
	}
	a, b, cross := page.Rows[0], page.Rows[1], page.Rows[2]
	if a.Disposition != "banned" || b.Channel != "header" || b.IP != ip || cross.Entry == nil || cross.Session != a.Session || !cross.CrossIP || len(cross.Reports) != 2 || cross.Reports[1].Notes != "openapi.json" || cross.Reports[0].Notes == "" {
		t.Fatal(string(raw))
	}
}
func TestPackageArchiveAccess(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "user", map[string]any{"action": "add", "name": "viewer", "role": "monitor", "password": fixturePassword}, 200)
	viewer := c.login(map[string]string{"name": "viewer", "password": fixturePassword})
	send := func(auth, path string, b []byte, want int) string {
		r := httptest.NewRequest("POST", "/local/package?"+path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	v, _ := c.srv.decoys.packageByID("pkg:status-preview")
	send(viewer, "action=inspect", v.archive, 403)
	send(c.admin, "action=inspect", []byte("broken"), 400)
	files := fstest.MapFS{"zip/meta.json": {Data: bytes.ReplaceAll(v.pkg.MetaJSON, []byte("status-preview"), []byte("site-preview"))}, "zip/honeypot.yak": {Data: v.pkg.Script}, "zip/assets/status.txt": {Data: v.pkg.Assets["assets/status.txt"]}}
	build := func() ([]byte, string) {
		b, err := hp.ArchiveFromFS(files, "zip")
		if err != nil {
			t.Fatal(err)
		}
		p, err := hp.LoadArchive(b)
		if err != nil {
			t.Fatal(err)
		}
		return b, p.Hash
	}
	data, h := build()
	send(c.admin, "action=install&hash=stale", data, 400)
	send(c.admin, "action=validate&hash="+h, data, 200)
	if _, ok := c.srv.decoys.packageByID("pkg:site-preview"); ok {
		t.Fatal("validation mutated catalog")
	}
	send(c.admin, "action=install&hash="+h, data, 200)
	if !bytes.Equal(data, c.call(c.admin, "package?id=pkg:site-preview&hash="+h, nil, 200)) {
		t.Fatal("not byte-identical")
	}
	c.call(viewer, "package?id=pkg:site-preview&hash="+h, nil, 403)
	send(c.admin, "action=install&hash="+h, data, 400)
	c.call(c.admin, "package-remove", map[string]string{"id": "pkg:site-preview", "hash": h}, 200)
	files["zip/honeypot.yak"].Data = append([]byte("// operator reviewed\n"), v.pkg.Script...)
	data, h = build()
	if !strings.Contains(send(c.admin, "action=inspect", data, 200), "\"trusted\":false") {
		t.Fatal("unknown script")
	}
	send(c.admin, "action=install&hash="+h, data, 400)
	var details struct{ ScriptHash string }
	if err := json.Unmarshal([]byte(send(c.admin, "action=inspect", data, 200)), &details); err != nil || len(details.ScriptHash) != 64 {
		t.Fatal("missing hash")
	}
	if err := os.WriteFile(filepath.Join(c.Directory, "trusted-honeypots.sha256"), []byte(details.ScriptHash+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	send(c.admin, "action=install&hash="+h, data, 200)
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	q := packageMount(t, c, "site-preview", "html-comment")
	c.call(c.admin, "mount", q, 200)
	c.call(c.admin, "package-remove", map[string]string{"id": q.Kind, "hash": h}, 400)
}

func TestPackageReconfigureStandalone(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	q := packageMount(t, c, "release-archive", "header")
	q.Bundle.HeaderName = "X-Release-Hint"
	q.Bundle.Scope = "/builds"
	c.call(c.admin, "mount", q, 200)
	get := func(path string) *httptest.ResponseRecorder { return exerciseEntry(c, "GET", path, "192.0.2.4", "") }
	active := c.srv.decoys.paths(manualKey(c.App.Current()))[0]
	if get("/").Header().Get("X-Release-Hint") != "" {
		t.Fatal("scope escaped")
	}
	link := get("/builds").Header().Get("X-Release-Hint")
	if !strings.HasSuffix(link, "/releases") {
		t.Fatal("missing release header")
	}
	if res := get(link); res.Code != 200 || !strings.Contains(res.Body.String(), "manifest.js") {
		t.Fatal(res)
	}
	if res := get(strings.TrimSuffix(link, "/releases") + "/manifest.js"); res.Code != 200 || !strings.HasPrefix(res.Header().Get("Content-Type"), "text/plain") || !strings.Contains(res.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatal(res)
	}
	q.Action = "configure"
	q.Created = active.Created
	q.Updated = active.Bundle.Updated
	q.Bundle.HeaderName = "Set-Cookie"
	c.call(c.admin, "mount", q, 400)
	if get(link).Code != 200 {
		t.Fatal("failed reconfiguration invalidated a link")
	}
	q.Bundle.Mode = "html-comment"
	q.Bundle.HeaderName = ""
	c.call(c.admin, "mount", q, 200)
	c.call(c.admin, "mount", q, 400)
	if get(link).Code != 404 || !strings.Contains(get("/builds").Body.String(), "<!--") {
		t.Fatal("reconfiguration failed")
	}
	if c.srv.decoys.paths(manualKey(c.App.Current()))[0].Created != active.Created {
		t.Fatal("lost mount history")
	}
	q.Action = "unmount"
	c.call(c.admin, "mount", q, 400)
	q.Updated = c.srv.decoys.paths(manualKey(c.App.Current()))[0].Bundle.Updated
	c.call(c.admin, "mount", q, 200)
	if strings.Contains(get("/builds").Body.String(), "<!--") {
		t.Fatal("unmount did not remove entry")
	}
}
