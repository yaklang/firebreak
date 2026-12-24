package community

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/policy"
)

func TestSemanticSearchCursorAndEvidenceIsolation(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	q := semanticQuery{Period: "1h", Search: "/DOCS", Category: "测试分类"}
	c.call(c.admin, "secvec", q, 400)
	const site = "docs.localhost"
	c.call(c.admin, "admission", change{Action: "manual", Domain: site, Mode: "honeypot", Confirm: true}, 200)
	c.call(c.admin, "user", map[string]string{"name": "viewer", "role": "monitor", "action": "add", "password": fixturePassword}, 200)
	viewer := c.login(map[string]string{"name": "viewer", "password": fixturePassword})
	ti := c.srv.insights
	wire := "GET /docs?token=PRIVATE&topic=中文demo HTTP/1.1\r\nHost: docs.localhost\r\nAuthorization: Bearer PRIVATE\r\nCookie: sid=PRIVATE\r\nX-Custom: PRIVATE\r\n\r\nPRIVATE"
	pos := strings.Index(wire, "中文demo")
	http := json.RawMessage(fmt.Sprintf(`{"result":{"alert":true,"coverage":{"input_bytes":%d},"evidence":{"start":%d,"end":%d,"field":{"location":"query"}}}}`, len(wire), pos, pos+len("中文demo")))
	now := time.Now().Add(-time.Minute)
	rows := []signal{}
	for i := 0; i < 36; i++ {
		id := fmt.Sprintf("entry-%02d", i)
		ev := contracts.Event{ID: id, Time: now, Kind: "detection", Result: contracts.DetectionResult{Semantic: &contracts.SecVecVerdict{HTTP: http, ClassCN: "测试分类", Credibility: .92}}}
		s := policy.Sample{Host: site, Method: "GET", IP: "127.0.0.1", Path: "/docs"}
		switch i {
		case 32:
			s.Host = "other.localhost"
		case 33:
			s.Path = "/another"
		case 34:
			ev.Result.Semantic = nil
		case 35:
			ev.Result.Semantic.ClassCN = "其他"
		}
		rows = append(rows, signal{s, "secvec", "", ev})
	}
	w := []byte(wire)
	ti.capture("entry-31", w, policy.CaptureComplete)
	clear(w)
	if err := ti.flush(nil, rows); err != nil {
		t.Fatal(err)
	}
	load := func() semanticPage {
		var p semanticPage
		data := c.call(viewer, "secvec", q, 200)
		if bytes.Contains(data, []byte("中文demo")) || bytes.Contains(data, []byte("httpObservation")) || json.Unmarshal(data, &p) != nil {
			t.Fatal("list leaked evidence")
		}
		return p
	}
	p := load()
	if p.Stats == nil || p.Stats.Total != 32 || p.Stats.Sources != 1 || len(p.Stats.Categories) != 2 || p.Stats.Packets != 0 || p.Rows[0].HasPacket || len(p.Rows) != 30 || p.Rows[0].ID != "entry-31" || p.Rows[0].HTTP != "alert" || p.Next == "" {
		t.Fatal("wrong filter, pagination or totals")
	}
	q.WithPacket = true
	c.call(viewer, "secvec", q, 400)
	var withPacket semanticPage
	if json.Unmarshal(c.call(c.admin, "secvec", q, 200), &withPacket) != nil || withPacket.Stats.Packets != 1 || len(withPacket.Rows) != 1 || !withPacket.Rows[0].HasPacket || withPacket.Rows[0].ID != "entry-31" {
		t.Fatal("packet filter mismatch")
	}
	if req := withPacket.Rows[0].Request; req == nil || req.Target != "/docs?token=PRIVATE&topic=中文demo" || req.Payload != "中文demo" || req.Location != "query" || req.TargetOffset == nil || *req.TargetOffset != pos-len("GET ") {
		t.Fatal("missing query or attributed bytes")
	}
	for _, term := range []string{"token=PRIVATE&topic", "中文demo", "sid=PRIVATE"} {
		for auth, total := range map[string]int{c.admin: 1, viewer: 0} {
			var page semanticPage
			if json.Unmarshal(c.call(auth, "secvec", semanticQuery{Period: "1h", Search: term}, 200), &page) != nil || page.Stats.Total != total || len(page.Rows) != total {
				t.Fatal("packet search bypassed role or failed to find retained request")
			}
		}
	}
	q.WithPacket = false
	newest := rows[1]
	newest.event.ID = "insert"
	if err := ti.flush(nil, []signal{newest}); err != nil {
		t.Fatal(err)
	}
	q.Cursor = p.Next
	p = load()
	if p.Stats != nil || len(p.Rows) != 2 || p.Rows[0].ID != "entry-01" || p.Rows[1].ID != "entry-00" || p.Next != "" {
		t.Fatal("same-second pagination skipped or repeated rows")
	}
	q.Cursor = "invalid"
	c.call(c.admin, "secvec", q, 400)
	c.call(c.admin, "secvec", semanticQuery{ID: "entry-32"}, 400)
	c.call(c.admin, "secvec", semanticQuery{ID: "entry-34"}, 400)
	q = semanticQuery{ID: "entry-31"}
	if bytes.Contains(c.call(viewer, "secvec", q, 200), []byte("packet")) {
		t.Fatal("monitor saw packet")
	}
	var detail struct{ Packet localPacket }
	raw := c.call(c.admin, "secvec", q, 200)
	if json.Unmarshal(raw, &detail) != nil || !detail.Packet.Original || detail.Packet.Wire != wire {
		t.Fatal("admin packet differs from original")
	}
	if _, err := ti.db.Exec("UPDATE secvec_packets SET stamp=0"); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(c.call(c.admin, "secvec", q, 200), []byte("packet")) {
		t.Fatal("expired packet returned")
	}
}

func TestRuleTrialDetached(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	q := ruleTrial{Source: ruleSource, Input: "GET /docs/preview HTTP/1.1\nHost: local.test\n\n"}
	run := func(who string, expected bool) {
		var result struct {
			Matched bool
			Count   int
			ID      string
		}
		raw := c.call(who, "rule-test", q, 200)
		if json.Unmarshal(raw, &result) != nil || result.Matched != expected || result.ID != "local-docs" || expected && result.Count != 1 || bytes.Contains(raw, []byte("preview")) {
			t.Fatalf("trial result: %s", raw)
		}
	}
	run(c.admin, true)
	q.Input = "GET /other HTTP/1.1\nHost: local.test\n\n"
	run(c.admin, false)
	if c.srv.generation != 1 || len(c.srv.rules) != 0 {
		t.Fatal("trial changed policy")
	}
	c.call(c.admin, "user", map[string]string{"name": "viewer", "role": "monitor", "action": "add", "password": fixturePassword}, 200)
	viewer := c.login(map[string]string{"name": "viewer", "password": fixturePassword})
	c.call(viewer, "rule-test", q, 403)
	c.call(c.admin, "rule", ruleEdit{Action: "save", Source: ruleSource, Generation: 1}, 200)
	q = ruleTrial{ID: "local-docs", Input: "GET /docs/preview HTTP/1.1\nHost: local.test"}
	run(viewer, true)
	if c.srv.rules[0].Enabled || c.srv.generation != 2 {
		t.Fatal("trial enabled a disabled rule")
	}
	q.Input = "not a request"
	c.call(c.admin, "rule-test", q, 400)
	q = ruleTrial{Source: "invalid", Input: "GET / HTTP/1.1\nHost: local.test"}
	c.call(c.admin, "rule-test", q, 400)
	s, err := parseFixture(fixture{"http", "POST /docs HTTP/1.1\nHost: local.test\n\n中文\nbody"})
	if err != nil || s.Body != "中文\nbody" {
		t.Fatalf("pasted body lost %q %v", s.Body, err)
	}
}

func TestLocalPacketPreservesBodyAndOffsets(t *testing.T) {
	const wire = "PUT /api/orders?draft=1&lang=zh HTTP/1.1\r\nHost: orders.localhost\r\nCookie: theme=light\r\nContent-Type: application/json\r\n\r\n{\"nested\":{\"名称\":\"示例\",\"memo\":\"原始内容\"}}"
	b := packetBuffer{}
	b.capture("body", []byte(wire), policy.CaptureComplete)
	data := b.takePacket("body")
	var p localPacket
	if json.Unmarshal(data, &p) != nil || p.Wire != wire || !p.Original || p.Partial || b.size != 0 || b.takePacket("body") != nil {
		t.Fatal("invalid local packet hand-off")
	}
	var obs httpSummary
	obs.Result.Coverage.InputBytes = len(wire)
	obs.Result.Evidence.Start = strings.Index(wire, "原始内容")
	obs.Result.Evidence.End = obs.Result.Evidence.Start + len("原始内容")
	obs.Result.Evidence.Field.Location = "body"
	obs.Result.Evidence.Localized = true
	req := previewPacket(data, obs)
	if req == nil || req.Target != "/api/orders?draft=1&lang=zh" || req.Payload != "原始内容" || req.Location != "body" || !req.Localized {
		t.Fatal("wrong body preview")
	}
	obs.Result.Evidence.End = len(wire) + 1
	if previewPacket(data, obs).Payload != "" {
		t.Fatal("invented invalid span")
	}
	input := bytes.Repeat([]byte{'A'}, localPacketLimit+1)
	input[1] = 0xff
	b.capture("partial", input, policy.CaptureComplete)
	if json.Unmarshal(b.takePacket("partial"), &p) != nil || !p.Partial || !bytes.Equal(p.WireBytes, input[:localPacketLimit]) {
		t.Fatal("binary or partial capture lost")
	}
	legacy := []byte(`{"wire":"GET /docs?topic=*** HTTP/1.1\r\n\r\n","partial":false}`)
	var old localPacket
	if json.Unmarshal(legacy, &old) != nil || old.Original || previewPacket(legacy, httpSummary{}).Target != "/docs?topic=***" {
		t.Fatal("legacy evidence misrepresented")
	}
}

func TestCommunityModeChangeIsScopedAndConfirmed(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	c.call(c.admin, "admission", change{Action: "manual", Mode: "waf", Domain: controlSite, Origin: origin.URL, DecoyPath: "/.well-known/firebreak-decoy/preview", Confirm: true}, 200)
	before := c.App.Current()
	next := false
	q := change{Action: "mode", Revision: before.Revision, Domain: controlSite, Enforce: &next, Origin: "http://127.0.0.1:5555"}
	c.call(c.admin, "admission", q, 400)
	q.Confirm = true
	q.Enforce = nil
	c.call(c.admin, "admission", q, 400)
	q.Enforce = &next
	q.Domain = "another.localhost"
	c.call(c.admin, "admission", q, 400)
	q.Domain = controlSite
	c.call(c.admin, "admission", q, 200)
	after := c.App.Current()
	if after.Enforce || after.Revision != before.Revision+1 || after.Site != before.Site || after.Origin != before.Origin || after.DecoyPath != before.DecoyPath {
		t.Fatal("mode update modified other settings")
	}
	next = true
	c.call(c.admin, "admission", q, 400)
	q.Revision = after.Revision
	c.call(c.admin, "admission", q, 200)
	if !c.App.Current().Enforce {
		t.Fatal("cannot return to enforcement")
	}
}

func TestCommunityWAFToSemanticEvidence(t *testing.T) {
	const sample = "/showcase/orders/ce-test?order=1+UNION+SELECT+1"
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer origin.Close()
	t.Run("default", func(t *testing.T) {
		c := newTestConsole(t, dir)
		if !bytes.Contains(c.call(c.admin, "rules", nil, 200), []byte(`"rules":[]`)) || len(c.Engine.Report().Rules) != 0 {
			t.Fatal("standalone WAF loaded defaults")
		}
		q := change{Action: "manual", Domain: controlSite, Origin: origin.URL, Mode: "waf", Confirm: true}
		c.call(c.admin, "admission", q, 200)
		if !c.App.Current().Enforce {
			t.Fatal("new site is not enforcing")
		}
		if w := exerciseEntry(c, "GET", "/api/orders?order=1", "192.0.2.60", ""); w.Code != 204 {
			t.Fatalf("normal request %d", w.Code)
		}
		if w := exerciseEntry(c, "GET", "/showcase/orders.bak", "192.0.2.60", ""); w.Code != 204 {
			t.Fatalf("legacy template still active %d", w.Code)
		}
		req := httptest.NewRequest("GET", sample, nil)
		req.RemoteAddr = "192.0.2.60:2345"
		req.Host = controlSite
		req.Header.Set("Authorization", "Bearer PRIVATE")
		req.Header.Set("Cookie", "sid=PRIVATE")
		w := httptest.NewRecorder()
		c.App.ServeHTTP(w, req)
		if w.Code != 403 || c.App.Status().Stats.Blocked != 1 || c.Engine.Report().Blocked != 1 {
			t.Fatalf("expected one intercepted request: %d", w.Code)
		}
		var page semanticPage
		for deadline := time.Now().Add(8 * time.Second); ; {
			if err := json.Unmarshal(c.call(c.admin, "secvec", semanticQuery{Period: "1h", Search: "/showcase/orders/ce-test"}, 200), &page); err != nil {
				t.Fatal(err)
			}
			if len(page.Rows) != 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no semantic event reached the console")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if page.Stats.Blocked != 1 || page.Stats.Total != 1 || page.Rows[0].Action != "block" || page.Rows[0].Engine != "secvec" || page.Rows[0].Credibility < .8 || !page.Rows[0].HasPacket {
			t.Fatalf("wrong SecVec result %+v", page.Rows)
		}
		raw := c.call(c.admin, "secvec", semanticQuery{ID: page.Rows[0].ID}, 200)
		if !bytes.Contains(raw, []byte("sid=PRIVATE")) || !bytes.Contains(raw, []byte("Bearer PRIVATE")) || !bytes.Contains(raw, []byte("1+UNION+SELECT+1")) {
			t.Fatal("incomplete original local evidence")
		}
		var logs analysisResult
		if err := json.Unmarshal(c.call(c.admin, "analysis", analysisRequest{View: "logs", Period: "1h", SemanticOnly: true}, 200), &logs); err != nil || logs.Blocked != 1 || len(logs.Logs) != 1 || logs.Logs[0].ID != page.Rows[0].ID {
			t.Fatal("analysis and SecVec disagree")
		}
		trial := c.call(c.admin, "test", fixture{"http", "GET " + sample + " HTTP/1.1\nHost: local.test\n\n"}, 200)
		if !bytes.Contains(trial, []byte(`"suggested":"block"`)) || c.Engine.Report().Blocked != 1 {
			t.Fatal("offline test did not preview local action or polluted totals")
		}
		observe := false
		q.Revision = 1
		q.Enforce = &observe
		c.call(c.admin, "admission", q, 200)
		q.Revision = 2
		q.Enforce = nil
		c.call(c.admin, "admission", q, 200)
	})
	c := newTestConsole(t, dir)
	if c.App.Current().Enforce {
		t.Fatal("explicit observation did not survive restart")
	}
	if w := exerciseEntry(c, "GET", sample, "192.0.2.61", ""); w.Code != 204 {
		t.Fatal("observation blocked traffic")
	}
	for deadline := time.Now().Add(time.Second * 3); c.Engine.Report().WouldBlock == 0; {
		if time.Now().After(deadline) {
			t.Fatal("missing would-block")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
