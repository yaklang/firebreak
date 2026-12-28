package community

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenXDRIntelCache(t *testing.T) {
	var requests atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/integration/v1/intel" || r.URL.Query().Get("kinds") != "ip" || r.URL.Query().Get("format") != "json" || r.Header.Get("Authorization") != "Bearer intel-test" {
			t.Error("incorrect intel request")
			w.WriteHeader(403)
			return
		}
		switch requests.Add(1) {
		case 1:
			w.Header().Set("ETag", `"snapshot"`)
			fmt.Fprint(w, `{"indicators":[{"type":"ip","value":"192.0.2.4","severity":4,"expires":null,"source":"openxdr:manual"},{"type":"ip","value":"192.0.2.5","severity":null,"expires":null,"source":"openxdr:blocked"}]}`)
		case 2:
			if r.Header.Get("If-None-Match") != `"snapshot"` {
				t.Error("missing conditional header")
			}
			w.WriteHeader(304)
		case 3:
			fmt.Fprint(w, `{"indicators":[{"type":"ip","value":"192.0.2.5","severity":4,"source":"openxdr:confirmed","expires":"not a date"}]}`)
		default:
			w.WriteHeader(503)
		}
	}))
	defer remote.Close()
	dir := t.TempDir()
	t.Setenv("FIREBREAK_OPENXDR_URL", remote.URL)
	t.Setenv("FIREBREAK_OPENXDR_INTEL_TOKEN", "intel-test")
	t.Run("fetch", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
		s := c.srv
		x := s.insights.intel
		waitXDR(t, func() bool { return x.health.success.Load() > 0 })
		var tables int
		if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='xdr_intel'").Scan(&tables); err != nil || tables != 0 {
			t.Fatal("feed cache in policy database", err)
		}
		if info, err := os.Stat(filepath.Join(dir, "openxdr-intel.cache")); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("missing or insecure cache", err)
		}
		view := x.view.Load()
		if view == nil || s.insights.xdr != nil || s.executor != nil {
			t.Fatal("unexpected enabled features")
		}
		if fault := x.refresh(context.Background()); fault != "" || x.view.Load() != view {
			t.Fatal("304 discarded snapshot")
		}
		if fault := x.refresh(context.Background()); fault != "payload" || x.view.Load() != view {
			t.Fatal("malformed feed replaced snapshot")
		}
	})
	t.Run("offline", func(t *testing.T) {
		c := newTestConsole(t, dir)
		x := c.srv.insights.intel
		waitXDR(t, func() bool { return x.health.fault.Load() != nil })
		if x.view.Load() == nil || x.view.Load().etag != `"snapshot"` {
			t.Fatal("lost cache")
		}
		for _, ip := range []string{"192.0.2.4", "192.0.2.5", "192.0.2.6"} {
			if exerciseEntry(c, "GET", "/", ip, "").Code != 200 {
				t.Fatal("intel blocked a visitor")
			}
		}
		waitXDR(t, func() bool { return len(x.status(controlSite, false)["matches"].([]intelVisit)) == 2 })
		body := c.call(c.admin, "status", nil, 200)
		if bytes.Contains(body, []byte("intel-test")) || !bytes.Contains(body, []byte(`"severity":null`)) || !bytes.Contains(body, []byte("openxdr:blocked")) || !bytes.Contains(body, []byte("openxdr:manual")) || bytes.Contains(body, []byte("192.0.2.6")) {
			t.Fatal("wrong IP tags")
		}
		if len(x.status("other.test", false)["matches"].([]intelVisit)) != 0 {
			t.Fatal("leaked visits to another site")
		}
	})
}

func TestOpenXDRIntelExport(t *testing.T) {
	configureXDR(t, "http://127.0.0.1")
	x := testExport(t, t.TempDir())
	i := new(xdrIntel)
	end := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	i.view.Store(decodeIntel([]byte(fmt.Sprintf(`{"indicators":[
 {"type":"ip","value":"192.0.2.4","source":"openxdr:blocked","severity":null},
 {"type":"cidr","value":"192.0.2.0/24","source":"openxdr:confirmed","severity":4,"expires":%q},
 {"type":"ip","value":"192.0.2.5","source":"openxdr:blocked","severity":null},
 {"type":"cidr","value":"2001:db8::/48","source":"openxdr:manual","severity":3,"expires":null},
 {"type":"domain","value":"example.org"}]}`, end.Format(time.RFC3339))), ""))
	i.visit(controlSite, "2001:db8::1", time.Now().UnixMilli(), nil)
	i.visit(controlSite, "2001:db8:1::1", time.Now().UnixMilli(), nil)
	if len(i.recent) != 1 || i.recent[0].CIDR != "2001:db8::/48" {
		t.Fatal("wrong IPv6 range")
	}
	i.visit(controlSite, "192.0.2.4", end.Add(-3*time.Minute).UnixMilli(), x)
	i.visit(controlSite, "192.0.2.4", end.UnixMilli(), x)
	i.visit(controlSite, "192.0.2.5", end.UnixMilli(), x)
	if len(x.in) != 1 {
		t.Fatalf("expected one independent finding, got %d", len(x.in))
	}
	if err := x.store([]xdrHit{<-x.in}, xdrLimit); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Severity int `json:"severity_id"`
	}
	line := testLines(t, x, 1)[0]
	if json.Unmarshal(line.body, &event) != nil || event.Severity != 4 || !bytes.Contains(line.body, []byte("intel:openxdr:confirmed")) || !bytes.Contains(line.body, []byte("192.0.2.4")) {
		t.Fatal("incorrect intel finding")
	}
}

func TestOpenXDRIntelRejectDefaultRoutes(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		body := fmt.Sprintf(`{"indicators":[{"type":"cidr","value":%q,"source":"openxdr:confirmed","severity":4}]}`, cidr)
		if decodeIntel([]byte(body), "") != nil {
			t.Errorf("accepted %s", cidr)
		}
	}
}

func TestOpenXDRIntelCacheFile(t *testing.T) {
	x := &xdrIntel{cache: filepath.Join(t.TempDir(), "openxdr-intel.cache")}
	body := []byte(`{"indicators":[]}`)
	if err := x.writeCache(body, `"one"`); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(x.cache)
	if err != nil {
		t.Fatal(err)
	}
	if err = x.writeCache(body, `"two"`); err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(x.cache)
	if err != nil || os.SameFile(first, second) {
		t.Fatal("updated cache in place", err)
	}
	if view := x.readCache(); view == nil || view.etag != `"two"` {
		t.Fatal("missing second feed")
	}
	x.scope[0]++
	if x.readCache() != nil {
		t.Fatal("accepted old scope")
	}
	x.scope[0]--
	if err = os.Truncate(x.cache, second.Size()-1); err != nil {
		t.Fatal(err)
	}
	if x.readCache() != nil {
		t.Fatal("accepted truncated feed")
	}
}
