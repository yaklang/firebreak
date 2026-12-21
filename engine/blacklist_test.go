package engine

import (
	"testing"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

func TestBlacklistOfflineAndStaleUpdates(t *testing.T) {
	dir := t.TempDir()
	restart := func() *Engine {
		t.Helper()
		e, err := New(dir, "edge-qa")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := restart()
	config := p.Policy{Generation: 1, Rules: p.Baseline(), Blacklist: &p.BlacklistPolicy{Revision: 5, Rules: []p.BlacklistRule{{ID: "global", Enabled: true, CIDR: "192.0.2.16/28", Reason: "test", AllSites: true}}}}
	if _, err := e.Apply(config); err != nil {
		t.Fatal(err)
	}
	e = restart()
	if _, err := e.Apply(p.Policy{Generation: 2, Rules: config.Rules}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(p.Policy{Generation: 3, Rules: config.Rules, Blacklist: &p.BlacklistPolicy{Revision: 4}}); err == nil {
		t.Fatal("stale revision removed a cached policy")
	}
	_, _, id := e.MatchAccess("192.0.2.17", "site.example", "GET", "/", time.Now())
	if id != "global" || e.Report().BlacklistRevision != 5 {
		t.Fatal("cached policy lost")
	}
	e.RecordBlacklist(id, true, time.Now().Add(-24*time.Hour))
	e.RecordBlacklist(id, false, time.Now())
	if s := e.Report().BlacklistCounts[id]; s.Blocked != 1 || s.Observed != 0 {
		t.Fatal(s)
	}
	if _, err := e.Apply(p.Policy{Generation: 4, Rules: config.Rules, Blacklist: &p.BlacklistPolicy{Revision: 6, Rules: []p.BlacklistRule{}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, id = restart().MatchAccess("192.0.2.17", "site.example", "GET", "/", time.Now()); id != "" {
		t.Fatal("removed policy returned after restart")
	}
}
