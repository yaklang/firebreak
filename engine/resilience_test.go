package engine

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

func TestPanickingAndErroringRuleIsIsolatedWhileHealthyRulesEnforce(t *testing.T) {
	e, err := NewWithOptions(t.TempDir(), "edge-fault-iso", Options{
		RuleBreakerThreshold: 100,
		RuleBreakerCooldown:  time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	healthyDef := p.BuildPathFireTpl("healthy-block", "Healthy Secret Path", "/secret", false, "block")
	healthyDef.Priority = 10
	healthyRule := p.Version{
		ID:         "healthy-block",
		Revision:   1,
		Definition: healthyDef,
	}
	healthyPred, err := p.Compile(healthyRule.Definition)
	if err != nil {
		t.Fatal(err)
	}

	panicRule := healthyRule
	panicRule.ID = "panicking-rule"
	panicRule.Definition.Priority = 1
	panicRule.Definition.Engine = "yak"

	errorRule := healthyRule
	errorRule.ID = "erroring-rule"
	errorRule.Definition.Priority = 2
	errorRule.Definition.Engine = "suricata"

	e.snapshot.Store(&policySnapshot{
		policy: p.Policy{Generation: 99, Rules: []p.Version{panicRule, errorRule, healthyRule}},
		compiled: []compiled{
			{
				version: panicRule,
				match: func(p.Sample) (bool, error) {
					panic("simulated yak VM internal panic")
				},
				breaker: &ruleBreaker{},
			},
			{
				version: errorRule,
				match: func(p.Sample) (bool, error) {
					return false, errors.New("simulated suricata timeout")
				},
				breaker: &ruleBreaker{},
			},
			{
				version: healthyRule,
				match:   healthyPred,
				breaker: &ruleBreaker{},
			},
		},
	})

	// Benign traffic MUST pass (no 503 disruption).
	benignReq := httptest.NewRequest(http.MethodGet, "http://example.test/products", nil)
	benignReq.Header.Set("X-Firebreak-Real-IP", "192.0.2.50")
	benignW := httptest.NewRecorder()
	if e.Serve(benignW, benignReq) {
		t.Fatalf("benign request was disrupted by faulty rules: status=%d", benignW.Code)
	}

	// Attack traffic MUST STILL be blocked by the healthy rule behind the faulty rules.
	attackReq := httptest.NewRequest(http.MethodGet, "http://example.test/secret/key", nil)
	attackReq.Header.Set("X-Firebreak-Real-IP", "192.0.2.51")
	attackW := httptest.NewRecorder()
	if !e.Serve(attackW, attackReq) || attackW.Code != http.StatusForbidden {
		t.Fatalf("healthy rule failed to block attack after faulty rules: handled=%v status=%d", attackW.Code != 200, attackW.Code)
	}

	rep := e.Report()
	if rep.RulePanics != 2 || rep.RuleErrors != 4 || rep.RecoveredPanics < 2 || rep.Blocked != 1 {
		t.Fatalf("unexpected fault metrics: %+v", rep)
	}
}

func TestPerRuleCircuitBreakerTripsSkipsFastAndSelfHeals(t *testing.T) {
	e, err := NewWithOptions(t.TempDir(), "edge-breaker", Options{
		RuleBreakerThreshold: 3,
		RuleBreakerCooldown:  40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var shouldFail atomic.Bool
	shouldFail.Store(true)

	flaky := p.Baseline()[0]
	flaky.ID = "flaky-rule"
	flaky.Definition.Priority = 1
	flaky.Definition.Action = "block"
	flaky.Definition.Engine = "yak"

	e.snapshot.Store(&policySnapshot{
		policy: p.Policy{Generation: 10, Rules: []p.Version{flaky}},
		compiled: []compiled{{
			version: flaky,
			breaker: &ruleBreaker{},
			match: func(s p.Sample) (bool, error) {
				calls.Add(1)
				if shouldFail.Load() {
					return false, errors.New("slow rule timeout")
				}
				return strings.HasPrefix(s.Path, "/blocked"), nil
			},
		}},
	})

	// First 3 requests fail and trip the breaker.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/ok", nil)
		w := httptest.NewRecorder()
		if e.Serve(w, req) {
			t.Fatalf("benign request %d should not be blocked on rule error", i)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 calls before trip, got %d", calls.Load())
	}
	if rep := e.Report(); rep.RulesTripped != 1 || rep.RuleBreakerTrips != 1 {
		t.Fatalf("expected breaker tripped, got %+v", rep)
	}

	// Next 50 concurrent requests during cooldown MUST skip the tripped rule completely.
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://example.test/ok", nil)
			w := httptest.NewRecorder()
			if e.Serve(w, req) {
				t.Errorf("request unexpectedly blocked during cooldown")
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 3 {
		t.Fatalf("tripped rule should not have been called during cooldown, got %d calls", calls.Load())
	}

	// Now fix the underlying rule and wait for cooldown to expire.
	shouldFail.Store(false)
	time.Sleep(55 * time.Millisecond)

	// Half-open probe succeeds and self-heals the rule, blocking the attack!
	attackReq := httptest.NewRequest(http.MethodGet, "http://example.test/blocked/admin", nil)
	attackW := httptest.NewRecorder()
	if !e.Serve(attackW, attackReq) || attackW.Code != http.StatusForbidden {
		t.Fatalf("expected self-healed rule to block attack, got status=%d", attackW.Code)
	}
	if rep := e.Report(); rep.RulesTripped != 0 {
		t.Fatalf("expected circuit breaker to self-heal, got RulesTripped=%d", rep.RulesTripped)
	}
}

func TestPanickingMatchSinkDoesNotDisruptEnforcement(t *testing.T) {
	e, err := New(t.TempDir(), "edge-sink")
	if err != nil {
		t.Fatal(err)
	}
	e.SetMatchSink(func(p.Match) {
		panic("telemetry sink exploded")
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.test/.env", nil)
	req.Header.Set("X-Firebreak-Real-IP", "192.0.2.88")
	w := httptest.NewRecorder()
	if !e.Serve(w, req) || w.Code != http.StatusForbidden {
		t.Fatalf("expected attack to still be blocked despite panicking sink, got status=%d", w.Code)
	}
	if rep := e.Report(); rep.RecoveredPanics < 1 || rep.Blocked != 1 {
		t.Fatalf("expected recovered panic counted, got %+v", rep)
	}
}

func TestSpoofedIPFloodCannotEvictBlockedAttacker(t *testing.T) {
	e, err := New(t.TempDir(), "edge-evict")
	if err != nil {
		t.Fatal(err)
	}
	d := p.BuildPathFireTpl("login-brute", "Login Brute Threshold", "/login", false, "threshold")
	d.Strategy = p.Strategy{HitCount: 2, WindowSeconds: 60, BlockSeconds: 300}
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{{ID: "login-brute", Revision: 1, Definition: d}}}); err != nil {
		t.Fatal(err)
	}

	// Trigger a threshold ban on attacker IP.
	attackerIP := "198.51.100.1"
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
		req.Header.Set("X-Firebreak-Real-IP", attackerIP)
		w := httptest.NewRecorder()
		e.Serve(w, req)
	}

	// Verify attacker is currently blocked.
	checkReq := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
	checkReq.Header.Set("X-Firebreak-Real-IP", attackerIP)
	checkW := httptest.NewRecorder()
	if !e.Serve(checkW, checkReq) || checkW.Code != http.StatusForbidden {
		t.Fatalf("expected attacker to be blocked before flood, got %d", checkW.Code)
	}

	// Flood spoofed IPs hashing onto the attacker's exact shard to guarantee
	// shard eviction (> maxCountersPerShard) without scanning all 32 shards.
	targetShard := shardIndex(makeCounterKey(false, "example.test", "login-brute", 1, attackerIP))
	for i, sent := 0, 0; sent < maxCountersPerShard+64 && i < 100000; i++ {
		ip := fmt.Sprintf("203.0.%d.%d", (i/250)+1, (i%250)+1)
		if shardIndex(makeCounterKey(false, "example.test", "login-brute", 1, ip)) != targetShard {
			continue
		}
		sent++
		req := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
		req.Header.Set("X-Firebreak-Real-IP", ip)
		e.Serve(httptest.NewRecorder(), req)
	}

	// Attacker MUST STILL be blocked because active bans are protected over unblocked entries!
	afterReq := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
	afterReq.Header.Set("X-Firebreak-Real-IP", attackerIP)
	afterW := httptest.NewRecorder()
	if !e.Serve(afterW, afterReq) || afterW.Code != http.StatusForbidden {
		t.Fatalf("spoofed IP flood evicted actively blocked attacker! got status=%d", afterW.Code)
	}
}

func TestHotReloadPreservesActiveThresholdBans(t *testing.T) {
	e, err := New(t.TempDir(), "edge-reload-bans")
	if err != nil {
		t.Fatal(err)
	}
	d := p.BuildPathFireTpl("login-brute", "Login Brute Threshold", "/login", false, "threshold")
	d.Strategy = p.Strategy{HitCount: 2, WindowSeconds: 60, BlockSeconds: 300}
	r1 := p.Version{ID: "login-brute", Revision: 1, Definition: d}
	if _, err := e.Apply(p.Policy{Generation: 1, Rules: []p.Version{r1}}); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
		req.Header.Set("X-Firebreak-Real-IP", "198.51.100.77")
		e.Serve(httptest.NewRecorder(), req)
	}

	// Hot-reload policy adding an unrelated rule while keeping r1 unchanged.
	r2 := p.Baseline()[0]
	r2.ID = "extra-rule"
	if _, err := e.Apply(p.Policy{Generation: 2, Rules: []p.Version{r1, r2}}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.test/login", nil)
	req.Header.Set("X-Firebreak-Real-IP", "198.51.100.77")
	w := httptest.NewRecorder()
	if !e.Serve(w, req) || w.Code != http.StatusForbidden {
		t.Fatalf("hot reload cleared active threshold ban for unchanged rule: status=%d", w.Code)
	}
}

func TestMatchRingBufferPreservesChronologicalOrderBeyondCapacity(t *testing.T) {
	e, err := New(t.TempDir(), "edge-ring")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < matchRingCapacity+60; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://example.test/.env?seq=%d", i), nil)
		req.Header.Set("X-Firebreak-Real-IP", fmt.Sprintf("198.51.100.%d", (i%200)+1))
		e.Serve(httptest.NewRecorder(), req)
	}
	rep := e.Report()
	if len(rep.Matches) != matchRingCapacity {
		t.Fatalf("expected %d matches in ring, got %d", matchRingCapacity, len(rep.Matches))
	}
	for i := 1; i < len(rep.Matches); i++ {
		if rep.Matches[i].At.Before(rep.Matches[i-1].At) {
			t.Fatalf("match ring order broken at index %d", i)
		}
	}
}

func BenchmarkEngineServeLargeBodyCaseInsensitive(b *testing.B) {
	e, err := New(b.TempDir(), "bench-large-body")
	if err != nil {
		b.Fatal(err)
	}
	// 256 KiB benign uppercase/mixed-case body against baseline case-insensitive rules.
	payload := strings.Repeat("SafeBusinessPayloadDataWithMixedCase0123456789\n", 5460)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/submit", strings.NewReader(payload))
			req.Header.Set("X-Firebreak-Real-IP", "192.0.2.7")
			w := httptest.NewRecorder()
			if e.Serve(w, req) {
				b.Fatal("unexpected block")
			}
		}
	})
}
