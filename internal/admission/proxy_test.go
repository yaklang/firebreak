package admission

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/firebreak/engine"
)

func TestSingleSiteProxyAndLocalPolicy(t *testing.T) {
	const site = "shop.test"
	inspector, err := engine.NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	var forwarded atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.Host != site || r.Header.Get("X-Firebreak-Entry") != "" || r.Header.Get("X-Firebreak-Real-IP") != "192.0.2.6" {
			t.Error("unexpected upstream request metadata")
		}
		_, _ = io.WriteString(w, "shop")
	}))
	defer origin.Close()
	entry := Entry{Port: 80, BackendPort: origin.Listener.Addr().(*net.TCPAddr).Port}
	r := &record{Plan: Plan{ID: "one", Domain: site, Scope: "domain", Entries: []Entry{entry}}}
	m := &Manager{opts: Options{
		Protection: inspector,
		LocalIPPolicy: func(host, ip string) (bool, bool) {
			return host == site && ip == "192.0.2.7", false
		},
	}}
	if err := m.start(r); err != nil {
		t.Fatal(err)
	}
	defer m.stop(r)
	client := &http.Client{Timeout: 5 * time.Second}
	check := func(host, ip string, want int) {
		t.Helper()
		req, err := http.NewRequest("GET", "http://"+r.listener.Addr().String()+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-Firebreak-Entry", entryKey(entry))
		req.Header.Set("X-Firebreak-Real-IP", ip)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || (want == 200 && string(body) != "shop") {
			t.Fatalf("%s %s got HTTP %d, want %d, read error %v", host, ip, resp.StatusCode, want, err)
		}
	}
	check(site, "192.0.2.6", http.StatusOK)
	check("another.test", "192.0.2.6", http.StatusMisdirectedRequest)
	check(site, "", http.StatusBadRequest)
	check(site, "192.0.2.7", http.StatusForbidden)
	r.observe.Store(true)
	check(site, "192.0.2.6", http.StatusOK)
	if forwarded.Load() != 2 {
		t.Fatal("unexpected number of requests reaching origin")
	}
}
