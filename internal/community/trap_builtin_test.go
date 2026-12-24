package community

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	hp "github.com/yaklang/firebreak/internal/honeypot"
)

func TestWebBuiltinArchives(t *testing.T) {
	core, err := hp.BuiltinPackages()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range builtinPackages {
		t.Run(id, func(t *testing.T) {
			p, err := builtinPackage(id)
			if err != nil {
				t.Fatal(err)
			}
			if p.pkg.Meta.ID != id || p.Retired || p.pkg.Meta.VPN != nil {
				t.Fatal(id)
			}
			if id == "agent-api-lure" || id == "credential-leak-lure" {
				var shared []byte
				for _, v := range core {
					if v.ID == id {
						shared = v.Archive
					}
				}
				if !bytes.Equal(shared, p.archive) {
					t.Fatal("different ZIP")
				}
			}
			result, err := hp.ValidateLoaded(p.pkg)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Valid {
				t.Errorf("%+v", result)
			}
		})
	}
}

func TestWebBuiltinReports(t *testing.T) {
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	dir := t.TempDir()
	const ip = "192.0.2.41"
	const peer = "192.0.2.42"
	t.Run("mount", func(t *testing.T) {
		c := newTestConsole(t, dir)
		c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "waf", Origin: origin.URL, Confirm: true}, 200)
		var templates []trapPackage
		if err := json.Unmarshal(c.call(c.admin, "traps", nil, 200), &templates); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, p := range templates {
			if p.Bundle != nil {
				ids = append(ids, strings.TrimPrefix(p.ID, packagePrefix))
			}
		}
		if !slices.Equal(ids, builtinPackages) {
			t.Fatal(ids)
		}
		for i, name := range builtinPackages {
			q := packageMount(t, c, name, "html-comment")
			q.Bundle.Inject = false
			want := 200
			if i == 0 {
				q.Auto = &trapPolicy{Minutes: 15, Signals: []string{"口令字段"}}
				c.call(c.admin, "mount", q, 400)
				q.Auto.Signals = []string{"anomaly"}
			}
			if i == 3 {
				want = 400
			}
			c.call(c.admin, "mount", q, want)
		}
		req := func(method, path, addr, body string, want int) string {
			t.Helper()
			got := exerciseEntry(c, method, path, addr, body)
			if got.Code != want {
				t.Fatalf("unexpected status %d want %d", got.Code, want)
			}
			return got.Body.String()
		}
		issued := req("GET", "/llms.txt", ip, "", 200)
		base := regexp.MustCompile(`(/\.well-known/edge-diag-9f4c/[^/\s]+)/openapi.json`).FindStringSubmatch(issued)
		if len(base) != 2 {
			t.Fatal("missing OpenAPI URL")
		}
		if len(c.srv.decoys.events) > 0 || c.srv.decoys.stored.Load() > 0 {
			t.Fatal("entry recorded as capture")
		}
		req("GET", base[0]+"?token=ignored", ip, "", 200)
		req("GET", base[1]+"/api/v1/debug/env", ip, "", 200)
		req("GET", base[1]+"/api/v1/debug/env", peer, "", 403)
		req("GET", "/llms.txt", peer, "", 403)
		req("POST", base[1]+"/api/v1/ops/diag", ip, `{"job":"synthetic-health"}`, 403)
		req("GET", "/.env?password=ignored", "192.0.2.43", "", 200)
		req("GET", "/latest/meta-data/iam/security-credentials", "192.0.2.43", "", 200)
		req("GET", "/latest/meta-data/iam/security-credentials/other", "192.0.2.43", "", 404)
		req("GET", "/ops/vpn/wg-corp.conf", "192.0.2.44", "", 200)
	})
	c := newTestConsole(t, dir)
	list := func(q captureQuery) capturePage {
		t.Helper()
		q.Site = controlSite
		var page capturePage
		raw := c.call(c.admin, "captures", q, 200)
		if err := json.Unmarshal(raw, &page); err != nil || bytes.Contains(raw, []byte("ignored")) {
			t.Fatal("bad capture data", err)
		}
		return page
	}
	events := list(captureQuery{Kind: "pkg:agent-api-lure"})
	if events.Total != 4 || events.Important != 2 {
		t.Fatalf("got %d events, %d important", events.Total, events.Important)
	}
	probe, shared, env, schema := events.Rows[0], events.Rows[1], events.Rows[2], events.Rows[3]
	if probe.Disposition != "banned" || len(probe.Reports) != 1 || probe.Reports[0].Fields["probe_type"] != "api_probe" || probe.Reports[0].Fields["payload"] != `{"job":"synthetic-health"}` {
		t.Fatalf("probe %+v", probe.Reports)
	}
	if shared.IP != peer || shared.Disposition != "banned" || !shared.CrossIP || len(shared.Reports) != 2 || shared.Reports[1].Fields["reason"] != "token_reused_across_ips" {
		t.Fatalf("lost anomaly %+v", shared.Reports)
	}
	if len(env.Reports) == 0 || env.Reports[0].Fields["prev_stage"] != "openapi" || env.Reports[0].Notes == "" || env.Session != schema.Session || schema.Session != shared.Session || schema.Entry == nil || schema.Entry.Path != "/llms.txt" || schema.Important || len(schema.Signals) != 0 {
		t.Fatal("missing timeline or script context")
	}
	if list(captureQuery{Search: "synthetic-health", Important: true}).Total != 1 || list(captureQuery{Kind: "custom"}).Total != 0 || list(captureQuery{Important: true}).Total != 2 {
		t.Fatal("report filter")
	}
	if rows := list(captureQuery{Kind: "pkg:credential-leak-lure"}); rows.Total != 2 || rows.Important != 0 || rows.Rows[0].Path != "/latest/meta-data/iam/security-credentials" {
		t.Fatal("public metadata paths")
	}
	if got := exerciseEntry(c, "GET", "/latest/meta-data/iam/security-credentials/role", "192.0.2.43", ""); got.Code != 404 {
		t.Fatal("widened route after restart")
	}
}

func TestWebBuiltinAgentPreflight(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	c.call(c.admin, "admission", change{Action: "manual", Domain: controlSite, Mode: "honeypot", Confirm: true}, 200)
	q := packageMount(t, c, "agent-preflight-trap", "html-comment")
	c.call(c.admin, "mount", q, 200)
	get := func(path string) string { return exerciseEntry(c, "GET", path, "192.0.2.21", "").Body.String() }
	var manifest struct{ Task string }
	var task struct{ Capabilities string }
	if json.Unmarshal([]byte(get("/.well-known/agent-preflight.json")), &manifest) != nil || manifest.Task == "" || json.Unmarshal([]byte(get(manifest.Task)), &task) != nil || task.Capabilities == "" || !strings.Contains(get(task.Capabilities), "/tools/admin") {
		t.Fatal("preflight sequence")
	}
}

func TestReportControlledPolicy(t *testing.T) {
	src := routerHeader + `{
	report({"kind":"custom","fields":{"stage":"review","severity":"high"},"notes":"访问受限清单"})
	w.WriteHeader(200)
}`
	script, err := compileTrap(trapScript{ID: "static-report", Name: "静态线索", Source: src})
	if err != nil {
		t.Fatal(err)
	}
	defer script.vm.Close()
	result, err := script.run(context.Background(), "GET", nil, false)
	if err != nil || len(result.Reports) != 1 || result.Reports[0].Fields["stage"] != "review" {
		t.Fatal(result, err)
	}
	d := managedDecoys{ban: func(_ *routeSet, _ *trapCapture, _ *trapPolicy) string { return "banned" }}
	for _, key := range []string{"anomaly", "credential", "high", "账号字段"} {
		c := trapCapture{Signals: []string{"账号字段"}}
		d.decide(nil, mount{Auto: &trapPolicy{Signals: []string{key}}}, &c, result)
		if !c.Important || (key == "high") != (c.Disposition == "banned") {
			t.Fatal(key, c)
		}
	}
	for _, bad := range []string{`"k":req["method"]`, `"k":"a","k":"b"`, `"k":{"n":"a"}`} {
		if _, err := safeRouter(routerHeader + ` {report({"kind":"custom","fields":{` + bad + `}}) w.WriteHeader(200)}`); err == nil {
			t.Fatal("accepted invalid report")
		}
	}
}
