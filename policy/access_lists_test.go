package policy

import (
	"testing"
	"time"
)

func TestBlacklistScopesAndConflicts(t *testing.T) {
	now := time.Now()
	end := now.Add(time.Hour)
	r := BlacklistRule{ID: "a", CIDR: "2001:db8::/64", Reason: "test", Enabled: true, Hosts: []string{"example.test"}, ExpiresAt: &end}
	b := &BlacklistPolicy{Revision: 1, Rules: []BlacklistRule{r}}
	x, err := CompileBlacklist(b)
	if err != nil {
		t.Fatal(err)
	}
	if x.Match("2001:db8::3", "EXAMPLE.TEST:443", now) != "a" || x.Match("2001:db8::3", "other.test", now) != "" || x.Match("2001:db8::3", "example.test", end) != "" {
		t.Fatal("scope/expiry mismatch")
	}
	w := &WhitelistPolicy{Enabled: true, Rules: []WhitelistRule{{ID: "w", Name: "post", Enabled: true, Hosts: r.Hosts, Methods: []string{"POST"}}}}
	if CheckAccessConflicts(b, w, now) == nil {
		t.Fatal("conditional full stack overlap")
	}
	w.Rules[0].Scope = WhitelistScopeWAFOnly
	if err = CheckAccessConflicts(b, w, now); err != nil {
		t.Fatal(err)
	}
	w.GlobalCIDRs = []string{"2001:db8::5"}
	if CheckAccessConflicts(b, w, now) == nil {
		t.Fatal("global overlap")
	}
	b.Rules[0].Hosts = nil
	if _, err = CompileBlacklist(b); err == nil {
		t.Fatal("empty scope became global")
	}
	if _, err = AccessPrefix("192.0.2.22/24"); err == nil {
		t.Fatal("host bits silently widened scope")
	}
}
