package community

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/internal/geoip"
	"github.com/yaklang/firebreak/policy"
)

func TestLocalAnalysisIsolationTrendsAndAssociations(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	const site = "files.localhost"
	c.call(c.admin, "analysis", analysisRequest{View: "overview", Period: "1h"}, 400)
	c.call(c.admin, "admission", change{Action: "manual", Domain: site, Mode: "honeypot", Confirm: true}, 200)
	c.call(c.admin, "user", map[string]string{"name": "monitor", "role": "monitor", "action": "add", "password": fixturePassword}, 200)
	viewer := c.login(map[string]string{"name": "monitor", "password": fixturePassword})
	q := analysisRequest{View: "overview", Period: "1h"}
	c.call("", "analysis", q, 401)
	ti := c.srv.insights
	resolver, err := geoip.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	ti.resolver.Store(resolver)
	now := time.Now().Add(-6 * time.Minute).Truncate(5 * time.Minute)
	hits := []signal{}
	add := func(ip string, stamp time.Time, host string) {
		e := contracts.Event{ID: fmt.Sprintf("evt-%02d", len(hits)), Time: stamp, Kind: "detection", Result: contracts.DetectionResult{Action: "observe", Suggested: "block", Evidence: contracts.Evidence{Rule: "sample", Coverage: "matched"}, Semantic: &contracts.SecVecVerdict{ClassCN: "路径异常", Credibility: .91}}}
		hits = append(hits, signal{policy.Sample{IP: ip, Host: host, Method: "GET", Path: "/docs/file?token=PRIVATE", Body: "PRIVATE", RawRequest: "PRIVATE"}, "secvec", "test", e})
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "127.0.0.1"} {
		for i := 0; i < 2; i++ {
			at := now
			if ip == "127.0.0.1" {
				at = now.Add(-10 * time.Minute)
			}
			add(ip, at, site)
		}
	}
	add("10.0.0.2", now, site)
	add("10.0.0.3", now, "another.localhost")
	add("1.1.1.1", now.Add(-2*time.Hour), site)
	add("1.1.1.1", now.Add(-2*time.Hour+time.Minute), site)
	hits[len(hits)-1].event.Result.Semantic = nil
	if err := ti.flush(map[area]int{{site, now.Unix(), "LOCAL", "", 0, 0}: 15}, hits); err != nil {
		t.Fatal(err)
	}
	load := func() analysisResult {
		var r analysisResult
		raw := c.call(viewer, "analysis", q, 200)
		if bytes.Contains(raw, []byte("PRIVATE")) || json.Unmarshal(raw, &r) != nil {
			t.Fatal("unsafe or invalid metadata")
		}
		return r
	}
	r := load()
	if r.Requests != 15 || r.Hits != 7 || r.Blocked != 0 || r.Semantic != 7 || r.SourceCount != 4 || len(r.Trend) != 60 || r.Categories[0].Name != "路径异常" {
		t.Fatalf("bad aggregate: %+v", r)
	}
	q.View = "sources"
	q.Search = "8.8.8"
	r = load()
	if r.Total != 1 || r.Sources[0].Country == "" || r.Sources[0].ASN == 0 || r.Sources[0].Related == nil || r.Sources[0].Related.Total != 1 || r.Sources[0].Related.Peers[0] != "1.1.1.1" {
		t.Fatalf("bad peer evidence: %+v", r.Sources)
	}
	q = analysisRequest{View: "logs", Period: "1h", IP: "1.1.1.1"}
	r = load()
	if r.Source == nil || r.Source.Hits != 2 || len(r.Logs) != 2 || r.Logs[0].Path != "/docs/file" || len(r.Episodes) != 1 {
		t.Fatal("IP timeline missing")
	}
	q.Period = "7d"
	r = load()
	if len(r.Episodes) != 2 || r.Episodes[0].Hits != 2 || r.Episodes[1].Hits != 2 || r.Episodes[1].First >= r.Episodes[0].First || len(r.Trend) != 56 {
		t.Fatal("separate visits should be visible in the longer IP history")
	}
	q.SemanticOnly = true
	r = load()
	if r.Hits != 3 || r.Semantic != 3 || len(r.Logs) != 3 {
		t.Fatal("SecVec review must only include semantic detections")
	}
	q.SemanticOnly = false
	q.Period = "1h"
	q.IP = "127.0.0.1"
	r = load()
	if r.Source.Related != nil || r.Source.Country != "LOCAL" {
		t.Fatal("fabricated location or association")
	}
	q.IP = ""
	q.Search = "file"
	q.Category = "路径异常"
	r = load()
	if r.Total != 7 {
		t.Fatal("bad search")
	}
	raw := c.call(viewer, "analysis", analysisRequest{View: "event", ID: "evt-00"}, 200)
	if !bytes.Contains(raw, []byte("路径异常")) || bytes.Contains(raw, []byte("PRIVATE")) {
		t.Fatal("unsafe or lost SecVec event")
	}
	c.call(viewer, "analysis", analysisRequest{View: "event", ID: "evt-07"}, 400)
	c.call(viewer, "analysis", analysisRequest{View: "logs", Period: "1h", IP: "bad"}, 400)
}

func TestAnalysisCountryTotalsRetainUnpinnedTraffic(t *testing.T) {
	var places []regionCount
	for i := 0; i < 60; i++ {
		for _, c := range []string{"US", "CN"} {
			places = append(places, regionCount{Country: c, Lat: float64(i + 1), Requests: 2, Hits: 1})
		}
	}
	places = mapPlaces(places)
	for _, c := range []string{"US", "CN"} {
		var requests, hits, pins int
		for _, p := range places {
			if p.Country == c {
				requests += p.Requests
				hits += p.Hits
				if p.Lat != 0 {
					pins++
				}
			}
		}
		if requests != 120 || hits != 60 || pins != 48 {
			t.Fatal("country totals changed when capping the number of visible cities")
		}
	}
}

func TestTrafficFromLocalGateway(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	if !c.srv.insights.connected {
		t.Skip("SDK predates the local metadata tap")
	}
	cfg := contracts.Policy{Site: "files.localhost", Mode: contracts.Honeypot}
	if err := c.App.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/readme", nil)
	r.RemoteAddr = "8.8.8.8:1234"
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	r.Host = "other.localhost"
	c.App.ServeHTTP(httptest.NewRecorder(), r)
	r.Host = cfg.Site
	c.App.ServeHTTP(httptest.NewRecorder(), r)
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		row, err := c.srv.insights.query(context.Background(), cfg.Site, analysisRequest{View: "overview", Period: "15m"})
		if err != nil {
			t.Fatal(err)
		}
		v := row.(*analysisResult)
		if v.Requests > 0 {
			if v.Requests != 1 || v.Hits != 0 || len(v.Places) != 1 || v.Places[0].Country != "US" {
				t.Fatal("untrusted forwarding header or decoy counted as an attack")
			}
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("no traffic from gateway")
}

func TestAnalysisScrollPreservesIPRankAndLogPosition(t *testing.T) {
	ti, err := openTelemetry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer ti.db.Close()
	const site = "docs.localhost"
	now := time.Now().Add(-time.Minute)
	var hits []signal
	for i := 1; i <= 35; i++ {
		ev := contracts.Event{ID: fmt.Sprintf("log-%02d", i), Time: now, Kind: "detection"}
		hits = append(hits, signal{policy.Sample{Host: site, IP: fmt.Sprintf("192.0.2.%d", i), Method: "GET", Path: "/docs"}, "firetpl", "example", ev})
	}
	if err = ti.flush(nil, hits); err != nil {
		t.Fatal(err)
	}
	load := func(q analysisRequest) *analysisResult {
		result, err := ti.query(context.Background(), site, q)
		if err != nil {
			t.Fatal(err)
		}
		return result.(*analysisResult)
	}
	sq := analysisRequest{View: "sources", Period: "1h", Scroll: true}
	lq := analysisRequest{View: "logs", Period: "1h", Scroll: true, Search: "DOCS"}
	a, b := load(sq), load(lq)
	if len(a.Sources) != 30 || len(b.Logs) != 30 || a.Next == "" || b.Next == "" {
		t.Fatal("missing first page")
	}
	// A source from page two takes the lead, and a same-second log is added.
	newHit := hits[0]
	rest := load(analysisRequest{View: "sources", Period: "1h", Scroll: true, Cursor: a.Next})
	newHit.sample.IP = rest.Sources[0].IP
	newHit.event.ID = "later"
	if err = ti.flush(nil, []signal{newHit}); err != nil {
		t.Fatal(err)
	}
	sq.Cursor, lq.Cursor = a.Next, b.Next
	c, d := load(sq), load(lq)
	if c.Next != "" || d.Next != "" || len(c.Sources) != 5 || len(d.Logs) != 5 || c.Sources[0].IP != newHit.sample.IP || d.Logs[0].ID != "log-05" || d.Logs[4].ID != "log-01" {
		t.Fatal("continuation shifted with new traffic")
	}
	sq.Cursor = ""
	sq.IP = c.Sources[4].IP
	if load(sq).Sources[0].IP != sq.IP {
		t.Fatal("linked source should be visible")
	}
	sq.Cursor = "invalid"
	if _, err = ti.query(context.Background(), site, sq); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}
