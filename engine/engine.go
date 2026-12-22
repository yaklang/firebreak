// Package engine executes immutable policies before an admitted request can
// reach its original application. Core connectivity is not needed on this path.
package engine

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/yaklang/firebreak/blockpage"
	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/firebreak/sitemap"
	"github.com/yaklang/yaklang/common/yak/yaklib/codec"
)

const (
	MaxBody                     = 2 << 20
	MaxPolicyBytes              = 4 << 20
	MaxPolicyRules              = 512
	DefaultMaxConcurrency       = 256
	DefaultQueueTimeout         = 100 * time.Millisecond
	DefaultObservationSlots     = 8
	DefaultRuleBreakerThreshold = 5
	DefaultRuleBreakerCooldown  = 30 * time.Second
	maxRuleBreakerCooldown      = 5 * time.Minute
	ruleErrorLogInterval        = 10 * time.Second
	OverloadFailClosed          = "fail-closed"
	OverloadFailOpen            = "fail-open"

	counterShardCount   = 32
	maxCountersPerShard = 512
	counterEvictProbes  = 16
	matchRingCapacity   = 200
)

// Options tunes inline inspection concurrency, bounded queueing, overload
// behavior, per-rule circuit breaking, and asynchronous observation slots.
type Options struct {
	// MaxConcurrency bounds concurrent CPU rule evaluations. Non-positive values
	// default to max(256, GOMAXPROCS*64).
	MaxConcurrency int
	// QueueTimeout bounds how long a request waits when all inspection slots are
	// busy. Zero defaults to DefaultQueueTimeout; negative disables waiting.
	QueueTimeout time.Duration
	// OverloadMode selects behavior when waiting for an inspection slot times out:
	// OverloadFailClosed (HTTP 503, default) or OverloadFailOpen (allow & count).
	OverloadMode string
	// ObservationSlots bounds async shadow inspections. Non-positive values
	// default to DefaultObservationSlots (8).
	ObservationSlots int
	// RuleBreakerThreshold is the consecutive error/panic count before a single
	// faulty rule is temporarily isolated in a circuit breaker. Non-positive
	// defaults to DefaultRuleBreakerThreshold (5).
	RuleBreakerThreshold int
	// RuleBreakerCooldown is the initial cooldown before a tripped rule allows a
	// single half-open recovery probe. Non-positive defaults to 30s.
	RuleBreakerCooldown time.Duration
	// MaxBodyMemoryBytes caps aggregate in-flight request body buffers across
	// concurrent requests. Zero defaults to DefaultMaxBodyMemoryBytes (64 MiB);
	// negative disables the global cap.
	MaxBodyMemoryBytes int64
	// SoftMemoryLimitBytes enables lightweight GC HeapInuse hysteresis monitoring
	// (shedding optional async observation and verbose blobs when >= 85%).
	SoftMemoryLimitBytes int64
	// BodyReadTimeout bounds slow request-body reads without arming a connection-
	// wide Server.ReadTimeout that breaks WebSockets/SSE/HTTP2 streams. Zero defaults
	// to DefaultBodyReadTimeout (15s); negative disables deadline adjustment.
	BodyReadTimeout time.Duration
	// EnableDiskREHSCache opts standalone CLI/Tengine deployments into persisting
	// local minirehs LoadOrCompile .rehs cache files under directory/rehs_cache
	// when Policy.CompiledImages is absent. Defaults to false to preserve volatile
	// policy storage invariants in shadowhttp helpers.
	EnableDiskREHSCache bool
}

// ruleBreaker isolates a single misbehaving/slow/panicking rule with a
// lock-free atomic fast path (~1 ns when healthy or open) and single-probe
// half-open self-healing so other healthy rules stay active at full speed.
type ruleBreaker struct {
	consecutiveErrors atomic.Int32
	totalErrors       atomic.Uint64
	trippedUntilNano  atomic.Int64
	backoffShift      atomic.Uint32
	probing           atomic.Bool
	lastLogNano       atomic.Int64
}

func (b *ruleBreaker) allow(nowNano int64) (allowed bool, isProbe bool) {
	until := b.trippedUntilNano.Load()
	if until == 0 {
		return true, false
	}
	if nowNano < until {
		return false, false
	}
	// Half-open: permit only one concurrent probe to avoid thundering herd.
	if b.probing.CompareAndSwap(false, true) {
		return true, true
	}
	return false, false
}

func (b *ruleBreaker) isTripped(nowNano int64) bool {
	until := b.trippedUntilNano.Load()
	return until != 0 && nowNano < until
}

func (b *ruleBreaker) recordSuccess(isProbe bool) {
	if b.consecutiveErrors.Load() != 0 {
		b.consecutiveErrors.Store(0)
	}
	if isProbe {
		b.trippedUntilNano.Store(0)
		b.backoffShift.Store(0)
		b.probing.Store(false)
	}
}

func (b *ruleBreaker) recordFailure(nowNano int64, isProbe bool, threshold int32, baseCooldown time.Duration) (tripped bool) {
	b.totalErrors.Add(1)
	if isProbe {
		// Half-open probe failed: re-open with exponential backoff capped at 5m.
		shift := b.backoffShift.Add(1)
		if shift > 4 {
			shift = 4
		}
		cooldown := baseCooldown << shift
		if cooldown > maxRuleBreakerCooldown {
			cooldown = maxRuleBreakerCooldown
		}
		b.trippedUntilNano.Store(nowNano + cooldown.Nanoseconds())
		b.probing.Store(false)
		return true
	}
	if b.consecutiveErrors.Add(1) >= threshold {
		b.backoffShift.Store(0)
		b.trippedUntilNano.Store(nowNano + baseCooldown.Nanoseconds())
		return true
	}
	return false
}

func (b *ruleBreaker) shouldLog(nowNano int64) bool {
	last := b.lastLogNano.Load()
	if nowNano-last < ruleErrorLogInterval.Nanoseconds() {
		return false
	}
	return b.lastLogNano.CompareAndSwap(last, nowNano)
}

type compiled struct {
	defaultBlockPage bool
	version          p.Version
	match            p.Predicate
	firetpl          *firetpl.CompiledTemplate
	channelMode      firetpl.ChannelMode
	suricataDetails  *p.EvidenceSuricataDetails
	breaker          *ruleBreaker
}

type policySnapshot struct {
	policy       p.Policy
	hash         [32]byte
	compiled     []compiled
	prefilter    *firetpl.PolicyPrefilter
	secvec       *secvecRuntime
	whitelist    *p.CompiledWhitelist
	blacklist    *p.CompiledBlacklist
	retiredCount int
	maxRespPeek  int
}

type counter struct {
	ruleTag      string
	start        time.Time
	window       time.Duration
	hits         int
	uniquePaths  map[string]struct{}
	blockedUntil time.Time
	touched      time.Time
}

type counterShard struct {
	mu       sync.Mutex
	counters map[string]*counter
}

type Engine struct {
	standalone        bool // immutable after construction
	exceptionActivity exceptionActivity
	denyActivity      denyActivity
	applyMu           sync.Mutex
	dir, id           string
	snapshot          atomic.Pointer[policySnapshot]

	shards [counterShardCount]counterShard

	matchMu               sync.Mutex
	matchRing             [matchRingCapacity]p.Match
	matchHead             int
	matchCount            int
	sink                  func(p.Match)
	digestSink            func(p.Match)
	localSecVecPacket     atomic.Pointer[func(string, []byte, p.SecVecCapture)]
	idleEvidenceSink      func([]p.Match)
	top10Store            *top10EvidenceStore
	targetedInductionHook atomic.Pointer[TargetedInductionFunc]

	inspected            atomic.Uint64
	whitelistHits        atomic.Uint64
	blocked              atomic.Uint64
	observed             atomic.Uint64
	wouldBlock           atomic.Uint64
	observationSkipped   atomic.Uint64
	observationErrors    atomic.Uint64
	observationTruncated atomic.Uint64
	overloadDropped      atomic.Uint64
	overloadPassed       atomic.Uint64
	ruleErrors           atomic.Uint64
	rulePanics           atomic.Uint64
	ruleBreakerTrips     atomic.Uint64
	recoveredPanics      atomic.Uint64

	started              time.Time
	slots                chan struct{}
	queueTimeout         time.Duration
	overloadMode         string
	observationSlots     chan struct{}
	ruleBreakerThreshold int32
	ruleBreakerCooldown  time.Duration
	bodyBudget           *bodyMemoryBudget
	memMonitor           *memoryPressureMonitor
	damper               *eventDamper
	bodyReadTimeout      time.Duration
	rehsCacheDir         string
}

var (
	gzipReaderPool sync.Pool
	bodyBufPool    = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 4096))
		},
	}
)

func (e *Engine) SetMatchSink(sink func(p.Match)) {
	e.matchMu.Lock()
	e.sink = sink
	e.matchMu.Unlock()
}

// OverloadMode reports the configured overload action (fail-closed or fail-open).
func (e *Engine) OverloadMode() string {
	if e == nil {
		return OverloadFailClosed
	}
	return e.overloadMode
}

// RecordRecoveredPanic increments the engine-level panic recovery counter when
// an outer wrapper (such as the gateway proxy) recovers a fault.
func (e *Engine) RecordRecoveredPanic() {
	if e != nil {
		e.recoveredPanics.Add(1)
	}
}

// BodyMemoryInUse returns the currently reserved aggregate request body buffer bytes.
func (e *Engine) BodyMemoryInUse() int64 {
	if e == nil || e.bodyBudget == nil {
		return 0
	}
	return e.bodyBudget.inUse.Load()
}

// BodyMemoryRejected returns how many requests hit the aggregate body memory cap.
func (e *Engine) BodyMemoryRejected() uint64 {
	if e == nil || e.bodyBudget == nil {
		return 0
	}
	return e.bodyBudget.rejected.Load()
}

// UnderMemoryPressure reports whether runtime HeapInuse exceeds the configured soft threshold.
func (e *Engine) UnderMemoryPressure() bool {
	if e == nil || e.memMonitor == nil {
		return false
	}
	return e.memMonitor.underPressure(time.Now().UnixNano())
}

func defaultConcurrency() int {
	n := runtime.GOMAXPROCS(0) * 64
	if n < DefaultMaxConcurrency {
		return DefaultMaxConcurrency
	}
	return n
}

func newEngine(directory, id string, opts Options) (*Engine, error) {
	maxConc := opts.MaxConcurrency
	if maxConc <= 0 {
		maxConc = defaultConcurrency()
	}
	obsSlots := opts.ObservationSlots
	if obsSlots <= 0 {
		obsSlots = DefaultObservationSlots
	}
	queueTimeout := opts.QueueTimeout
	if queueTimeout == 0 {
		queueTimeout = DefaultQueueTimeout
	} else if queueTimeout < 0 {
		queueTimeout = 0
	}
	mode := opts.OverloadMode
	if mode == "" {
		mode = OverloadFailClosed
	}
	if mode != OverloadFailClosed && mode != OverloadFailOpen {
		return nil, fmt.Errorf("未知的过载保护策略：%s", mode)
	}
	breakerThreshold := opts.RuleBreakerThreshold
	if breakerThreshold <= 0 {
		breakerThreshold = DefaultRuleBreakerThreshold
	}
	breakerCooldown := opts.RuleBreakerCooldown
	if breakerCooldown <= 0 {
		breakerCooldown = DefaultRuleBreakerCooldown
	}
	bodyReadTimeout := opts.BodyReadTimeout
	if bodyReadTimeout == 0 {
		bodyReadTimeout = DefaultBodyReadTimeout
	} else if bodyReadTimeout < 0 {
		bodyReadTimeout = 0
	}
	var rehsCacheDir string
	if opts.EnableDiskREHSCache {
		rehsCacheDir = directory
	}
	e := &Engine{
		dir:                  directory,
		rehsCacheDir:         rehsCacheDir,
		id:                   id,
		started:              time.Now().UTC(),
		slots:                make(chan struct{}, maxConc),
		queueTimeout:         queueTimeout,
		overloadMode:         mode,
		observationSlots:     make(chan struct{}, obsSlots),
		ruleBreakerThreshold: int32(breakerThreshold),
		ruleBreakerCooldown:  breakerCooldown,
		bodyBudget:           newBodyMemoryBudget(opts.MaxBodyMemoryBytes),
		memMonitor:           newMemoryPressureMonitor(opts.SoftMemoryLimitBytes),
		damper:               newEventDamper(),
		bodyReadTimeout:      bodyReadTimeout,
		top10Store:           newTop10EvidenceStore(),
	}
	for i := range e.shards {
		e.shards[i].counters = map[string]*counter{}
	}
	return e, nil
}

func New(directory, id string) (*Engine, error) {
	return NewWithOptions(directory, id, Options{})
}

func NewWithOptions(directory, id string, opts Options) (*Engine, error) {
	e, err := newEngine(directory, id, opts)
	if err != nil {
		return nil, err
	}
	cached, err := loadExceptions(directory)
	if err != nil {
		return nil, err
	}
	denies, err := loadBlacklist(directory)
	if err != nil {
		return nil, err
	}
	policy := p.Policy{Rules: p.Baseline(), Exceptions: cached, Blacklist: denies}
	if _, err = e.Apply(policy); err != nil {
		return nil, err
	}
	return e, nil
}

func ruleTag(id string, rev int) string {
	return id + ":" + strconv.Itoa(rev)
}

func (e *Engine) SiteMapPolicy() *sitemap.LearningPolicy {
	if e == nil {
		return nil
	}
	snap := e.snapshot.Load()
	if snap == nil {
		return nil
	}
	return snap.policy.SiteMapLearning
}

func (e *Engine) Apply(policy p.Policy) (p.Report, error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	cur := e.snapshot.Load()
	var previous *p.ExceptionPolicy
	var prevLearning *sitemap.LearningPolicy
	var prevSecVec *p.SecVecPolicy
	var prevWhitelist *p.WhitelistPolicy
	if cur != nil {
		previous = cur.policy.Exceptions
		prevLearning = cur.policy.SiteMapLearning
		prevSecVec = cur.policy.SecVec
		prevWhitelist = cur.policy.Whitelist
	}
	if policy.Exceptions == nil {
		policy.Exceptions = previous
	}
	if policy.SiteMapLearning == nil {
		policy.SiteMapLearning = prevLearning
	}
	if policy.Whitelist == nil {
		policy.Whitelist = prevWhitelist
	}
	if cur != nil && cur.policy.Blacklist != nil {
		old := cur.policy.Blacklist
		if policy.Blacklist == nil {
			policy.Blacklist = old
		}
		if policy.Blacklist.Revision < old.Revision || (policy.Blacklist.Revision == old.Revision && !reflect.DeepEqual(policy.Blacklist, old)) {
			return p.Report{}, errors.New("黑名单版本冲突")
		}
	}
	compiledBL, err := p.CompileBlacklist(policy.Blacklist)
	if err != nil {
		return p.Report{}, err
	}
	var compiledWL *p.CompiledWhitelist
	if policy.Whitelist != nil {
		var wlErr error
		compiledWL, wlErr = p.CompileWhitelist(policy.Whitelist)
		if wlErr != nil {
			return p.Report{}, wlErr
		}
	}
	if policy.Exceptions != nil {
		if err := policy.Exceptions.Validate(); err != nil {
			return p.Report{}, err
		}
		if previous != nil && (policy.Exceptions.Revision < previous.Revision || (policy.Exceptions.Revision == previous.Revision && !reflect.DeepEqual(policy.Exceptions, previous))) {
			return p.Report{}, errors.New("检测例外版本冲突")
		}
	}
	if policy.SiteMapLearning != nil {
		if err := policy.SiteMapLearning.Validate(); err != nil {
			return p.Report{}, err
		}
		if prevLearning != nil && (policy.SiteMapLearning.Revision < prevLearning.Revision || (policy.SiteMapLearning.Revision == prevLearning.Revision && !reflect.DeepEqual(policy.SiteMapLearning, prevLearning))) {
			return p.Report{}, errors.New("站点地图学习配置版本冲突")
		}
	}
	if policy.SecVec != nil {
		if err := policy.SecVec.Validate(); err != nil {
			return p.Report{}, err
		}
		svCopy := *policy.SecVec
		svCopy.LocalTextFields = append([]p.SecVecTextField(nil), svCopy.LocalTextFields...)
		if len(svCopy.CustomPayloadModel) > 0 {
			svCopy.CustomPayloadModel = append([]byte(nil), svCopy.CustomPayloadModel...)
		}
		policy.SecVec = &svCopy
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return p.Report{}, err
	}
	if len(raw) > MaxPolicyBytes || len(policy.Rules) > MaxPolicyRules || policy.Generation < 0 {
		return p.Report{}, errors.New("防护策略超出范围")
	}
	hash := sha256.Sum256(raw)
	if cur != nil {
		if policy.Generation < cur.policy.Generation {
			return p.Report{}, errors.New("拒绝旧版本策略")
		}
		if policy.Generation == cur.policy.Generation {
			excChanged := policy.Exceptions != nil && (previous == nil || policy.Exceptions.Revision > previous.Revision)
			smChanged := policy.SiteMapLearning != nil && (prevLearning == nil || policy.SiteMapLearning.Revision > prevLearning.Revision)
			svChanged := !reflect.DeepEqual(policy.SecVec, prevSecVec)
			wlChanged := !reflect.DeepEqual(policy.Whitelist, prevWhitelist)
			imgChanged := !reflect.DeepEqual(policy.CompiledImages, cur.policy.CompiledImages)
			if hash != cur.hash && (excChanged || smChanged || svChanged || wlChanged || imgChanged) {
				// Independently updated exceptions, sitemap learning, SecVec, whitelist, or prebuilt .rehs images may accompany the same rules generation.
				base := policy
				base.Exceptions = previous
				base.SiteMapLearning = prevLearning
				base.SecVec = prevSecVec
				base.Whitelist = prevWhitelist
				base.CompiledImages = cur.policy.CompiledImages
				b, _ := json.Marshal(base)
				if sha256.Sum256(b) != cur.hash {
					return p.Report{}, errors.New("同一代规则内容不一致")
				}
			} else if hash != cur.hash {
				return p.Report{}, errors.New("同一代策略内容不一致")
			}
			if hash == cur.hash {
				return e.Report(), nil
			}
		}
	}

	var svRuntime *secvecRuntime
	if policy.SecVec != nil && policy.SecVec.Enabled {
		if cur != nil && cur.secvec != nil && reflect.DeepEqual(policy.SecVec, prevSecVec) {
			// Preserve active EdgeGuard sliding-window IP risk state across rule/exception updates
			svRuntime = cur.secvec
		} else {
			svRuntime, err = buildSecVecRuntime(policy.SecVec)
			if err != nil {
				return p.Report{}, err
			}
		}
	}

	retireRegex := svRuntime != nil && policy.SecVec.ShouldRetireLegacyRegexBuiltins()
	useLazyPCRE := policy.CompiledImages != nil && policy.CompiledImages.RulesHash != ""

	type compiledWithMeta struct {
		item   compiled
		bundle p.CompiledRuleBundle
	}
	built := make([]compiledWithMeta, 0, len(policy.Rules))
	ids := map[string]bool{}
	activeTags := make(map[string]bool, len(policy.Rules))
	yakCount := 0
	retiredCount := 0
	maxRespPeek := firetpl.DefaultResponseMaxBody
	for _, v := range policy.Rules {
		if ids[v.ID] || v.ID == "" || len(v.ID) > 64 || v.Revision < 1 {
			return p.Report{}, errors.New("规则标识或版本无效")
		}
		ids[v.ID] = true
		if retireRegex && p.IsSecVecRetiredRegexBuiltin(v.ID) {
			retiredCount++
			continue
		}
		activeTags[ruleTag(v.ID, v.Revision)] = true
		if v.Definition.Engine == "yak" {
			yakCount++
			if yakCount > 16 {
				return p.Report{}, errors.New("每个节点最多加载 16 条 Yak 规则")
			}
		}
		bundle, errs := p.ValidateAndCompileBundle(v.Definition, policy.Channels, useLazyPCRE)
		if len(errs) > 0 {
			return p.Report{}, fmt.Errorf("规则 %s：%s", v.ID, strings.Join(errs, "；"))
		}
		item := compiled{
			version:         v,
			match:           bundle.Predicate,
			suricataDetails: bundle.SuricataDetails,
			breaker:         &ruleBreaker{},
		}
		if v.Definition.Engine == "firetpl" && bundle.FireTpl != nil {
			ct := bundle.FireTpl
			item.firetpl = ct
			item.defaultBlockPage = defaultBlockResponse(v.ID, ct.Template)
			item.channelMode = ct.Mode
			if ct.Template.Response != nil && ct.Template.Response.MaxBodyBytes > maxRespPeek {
				maxRespPeek = ct.Template.Response.MaxBodyBytes
			}
		}
		built = append(built, compiledWithMeta{item: item, bundle: bundle})
	}
	sort.SliceStable(built, func(i, j int) bool {
		return built[i].item.version.Definition.Priority < built[j].item.version.Definition.Priority
	})
	items := make([]compiled, len(built))
	pfEntries := make([]firetpl.PrefilterRuleEntry, 0, len(built))
	for i, bm := range built {
		items[i] = bm.item
		entry := firetpl.PrefilterRuleEntry{
			RuleIndex: i,
			Engine:    bm.item.version.Definition.Engine,
			RawSource: bm.item.version.Definition.Source,
		}
		switch bm.item.version.Definition.Engine {
		case "firetpl":
			entry.ChannelMode = bm.item.channelMode
			entry.Compiled = bm.item.firetpl
		case "suricata":
			entry.SuricataSrc = bm.item.version.Definition.Source
			entry.ParsedSuri = bm.bundle.ParsedSuricata
		case "yak":
			entry.YakFast = bm.bundle.YakFast
		}
		pfEntries = append(pfEntries, entry)
	}
	rulesHash := firetpl.ComputePrefilterRulesHash(policy.Channels, pfEntries)
	prefilter := firetpl.NewPolicyPrefilterOrLoad(pfEntries, policy.CompiledImages, rulesHash, e.rehsCacheDir)
	if cur != nil && !reflect.DeepEqual(previous, policy.Exceptions) {
		if err := persistExceptions(e.dir, policy.Exceptions); err != nil {
			return p.Report{}, err
		}
	}
	if cur != nil && e.dir != "" && policy.Blacklist != nil && !reflect.DeepEqual(cur.policy.Blacklist, policy.Blacklist) {
		if err := persistConfig(e.dir, denyCache, policy.Blacklist); err != nil {
			return p.Report{}, err
		}
	}
	e.snapshot.Store(&policySnapshot{
		blacklist:    compiledBL,
		policy:       policy,
		hash:         hash,
		compiled:     items,
		prefilter:    prefilter,
		secvec:       svRuntime,
		whitelist:    compiledWL,
		retiredCount: retiredCount,
		maxRespPeek:  maxRespPeek,
	})
	// Preserve active rate/threshold state (including ongoing bans) for rules
	// whose (ID, Revision) did not change, while pruning removed/updated rules.
	for i := range e.shards {
		e.shards[i].mu.Lock()
		for k, c := range e.shards[i].counters {
			if !activeTags[c.ruleTag] {
				delete(e.shards[i].counters, k)
			}
		}
		e.shards[i].mu.Unlock()
	}
	return e.Report(), nil
}

func (e *Engine) snapshotMatchesLocked() []p.Match {
	if e.matchCount == 0 {
		return []p.Match{}
	}
	out := make([]p.Match, e.matchCount)
	if e.matchCount < matchRingCapacity {
		copy(out, e.matchRing[:e.matchCount])
		return out
	}
	// Ring is full: matchHead points to the oldest element.
	n := copy(out, e.matchRing[e.matchHead:])
	copy(out[n:], e.matchRing[:e.matchHead])
	return out
}

func (e *Engine) recordMatch(event p.Match) func(p.Match) {
	e.matchMu.Lock()
	e.matchRing[e.matchHead] = event
	e.matchHead = (e.matchHead + 1) % matchRingCapacity
	if e.matchCount < matchRingCapacity {
		e.matchCount++
	}
	sink := e.sink
	e.matchMu.Unlock()
	return sink
}

func (e *Engine) dispatchSink(sink func(p.Match), event p.Match) {
	if sink == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			e.recoveredPanics.Add(1)
			slog.Error("protection match sink panic recovered", "edge", e.id, "rule", event.RuleID, "panic", r)
		}
	}()
	sink(event)
}

func (e *Engine) Report() p.Report {
	now := time.Now().UTC()
	nowNano := now.UnixNano()
	snap := e.snapshot.Load()
	var generation int64
	active := []p.Version{}
	tripped := 0
	var svStats *p.SecVecReportStats
	if snap != nil {
		generation = snap.policy.Generation
		for _, v := range snap.policy.Rules {
			if v.ExpiresAt == nil || v.ExpiresAt.After(now) {
				active = append(active, v)
			}
		}
		for _, item := range snap.compiled {
			if item.breaker != nil && item.breaker.isTripped(nowNano) {
				tripped++
			}
		}
		loadedFromImg := snap.prefilter != nil && snap.prefilter.LoadedFromImage
		alwaysOn := 0
		if snap.prefilter != nil && snap.prefilter.Req != nil {
			alwaysOn += snap.prefilter.Req.DatabaseInfo().NumAlwaysOn + snap.prefilter.Req.AlwaysEvalCount()
		}
		if snap.secvec != nil {
			rt := snap.secvec
			egStats := rt.guard.Stats()
			trialID := ""
			if t := rt.cfg.SiteTrial; t.Active(time.Now()) {
				trialID = t.ID
			}
			svStats = &p.SecVecReportStats{
				Enabled:        true,
				EngineVersion:  p.SecVecVersion,
				HTTP:           rt.http.stats(),
				Mode:           rt.cfg.EffectiveMode(),
				TrialSupported: true, TrialID: trialID, MinCredibility: rt.cfg.EffectiveMinCredibility(),
				ModelSHA256:                   rt.modelSHA256,
				RetiredRegexRules:             snap.retiredCount,
				LoadedFromREHSImage:           loadedFromImg,
				PrefilterAlwaysOn:             alwaysOn,
				TotalEvaluated:                rt.totalEvaluated.Load(),
				ShortCircuited:                rt.shortCircuitFast.Load(),
				BudgetThrottled:               egStats.BudgetThrottled,
				DensityBombs:                  egStats.DensityBombs,
				BenignRegexOrConfigSuppressed: rt.benignSuppressed.Load(),
				LowCredSuppressed:             rt.lowCredSuppressed.Load(),
				FastSkippedParams:             rt.fastSkippedParams.Load(),
				AllowlistVetoed:               rt.allowlistVetoed.Load(),
				OODAbstained:                  rt.oodAbstained.Load(),
				T2GrayZoneObserved:            rt.t2GrayZone.Load(),
				DecompressedBodies:            rt.decompressedBodies.Load(),
				CompressionBombsTruncated:     rt.bombTruncated.Load(),
				TargetedInductionTriggered:    rt.inductionCount.Load(),
				ShadowAgreements:              rt.shadowAgree.Load(),
				ShadowRegexFPFiltered:         rt.shadowFPFiltered.Load(),
				ShadowSecVecNovelHits:         rt.shadowNovel.Load(),
				DigestsEmitted:                rt.digestsEmitted.Load(),
				IdleEvidenceFlushed:           rt.idleFlushed.Load(),
			}
		} else if loadedFromImg {
			svStats = &p.SecVecReportStats{
				Enabled:             false,
				LoadedFromREHSImage: true,
				PrefilterAlwaysOn:   alwaysOn,
			}
		}
	}
	e.matchMu.Lock()
	matches := e.snapshotMatchesLocked()
	e.matchMu.Unlock()
	var rev, siteMapRev, wlRev int64
	if snap != nil && snap.policy.Exceptions != nil {
		rev = snap.policy.Exceptions.Revision
		matches = snap.policy.Exceptions.FilterMatches(matches)
	}
	if snap != nil && snap.policy.SiteMapLearning != nil {
		siteMapRev = snap.policy.SiteMapLearning.Revision
	}
	if snap != nil && snap.policy.Whitelist != nil {
		wlRev = snap.policy.Whitelist.Revision
	}
	var blRev int64
	var counts map[string]p.BlacklistStat
	if snap != nil && snap.policy.Blacklist != nil {
		blRev = snap.policy.Blacklist.Revision
		counts = e.denyActivity.totals(snap.policy.Blacklist)
	}
	return p.Report{
		BlacklistSupport: p.BlacklistCapability, BlacklistRevision: blRev, BlacklistCounts: counts,
		WhitelistRevision: wlRev,
		WhitelistHits:     e.whitelistHits.Load(),
		ExceptionSupport:  p.ExceptionCapability, ExceptionRevision: rev, ExceptionCounts: e.exceptionActivity.totals(),
		SiteMapSupport: sitemap.Capability, SiteMapRevision: siteMapRev,
		SecVec:               svStats,
		Observed:             e.observed.Load(),
		WouldBlock:           e.wouldBlock.Load(),
		ObservationSkipped:   e.observationSkipped.Load(),
		ObservationErrors:    e.observationErrors.Load(),
		ObservationTruncated: e.observationTruncated.Load(),
		Generation:           generation,
		Rules:                active,
		Matches:              matches,
		Inspected:            e.inspected.Load(),
		Blocked:              e.blocked.Load(),
		OverloadDropped:      e.overloadDropped.Load(),
		OverloadPassed:       e.overloadPassed.Load(),
		RuleErrors:           e.ruleErrors.Load(),
		RulePanics:           e.rulePanics.Load(),
		RuleBreakerTrips:     e.ruleBreakerTrips.Load(),
		RulesTripped:         tripped,
		RecoveredPanics:      e.recoveredPanics.Load(),
		StartedAt:            e.started,
		ObservedAt:           now,
	}
}

func (e *Engine) acquireSlot(ctx context.Context) bool {
	select {
	case e.slots <- struct{}{}:
		return true
	default:
	}
	if e.queueTimeout <= 0 {
		return false
	}
	timer := time.NewTimer(e.queueTimeout)
	defer timer.Stop()
	select {
	case e.slots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func readBoundedBody(r io.ReadCloser, contentLength int64, limit int) ([]byte, bool, error) {
	if r == nil || r == http.NoBody {
		return nil, false, nil
	}
	defer func() { _ = r.Close() }()
	// net/http enforces the declared length. Keep the allocation within it
	// here too, including when Serve is called with a custom request body.
	if contentLength > 0 && contentLength <= int64(limit) {
		out := make([]byte, int(contentLength)+1)
		n, err := io.ReadFull(r, out)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, false, err
		}
		if int64(n) > contentLength {
			if n > limit {
				return nil, true, nil
			}
			return nil, false, errors.New("request body exceeds declared length")
		}
		return out[:n], false, nil
	}
	buf := bodyBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	_, err := io.Copy(buf, io.LimitReader(r, int64(limit)+1))
	if err != nil {
		if buf.Cap() <= 64<<10 {
			bodyBufPool.Put(buf)
		}
		return nil, false, err
	}
	if buf.Len() > limit {
		if buf.Cap() <= 64<<10 {
			bodyBufPool.Put(buf)
		}
		return nil, true, nil
	}
	if buf.Len() == 0 {
		if buf.Cap() <= 64<<10 {
			bodyBufPool.Put(buf)
		}
		return nil, false, nil
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	if buf.Cap() <= 64<<10 {
		bodyBufPool.Put(buf)
	}
	return out, false, nil
}

func decodeBody(encoding string, body []byte, limit int) ([]byte, int) {
	if encoding == "" || encoding == "identity" {
		return body, 0
	}
	switch encoding {
	case "gzip", "x-gzip":
		var gz *gzip.Reader
		var err error
		if pooled := gzipReaderPool.Get(); pooled != nil {
			gz = pooled.(*gzip.Reader)
			err = gz.Reset(bytes.NewReader(body))
		} else {
			gz, err = gzip.NewReader(bytes.NewReader(body))
		}
		if err != nil {
			return nil, http.StatusBadRequest
		}
		buf := bodyBufPool.Get().(*bytes.Buffer)
		buf.Reset()
		_, readErr := io.Copy(buf, io.LimitReader(gz, int64(limit)+1))
		closeErr := gz.Close()
		if readErr == nil && closeErr == nil {
			gzipReaderPool.Put(gz)
		}
		if readErr != nil || closeErr != nil {
			if buf.Cap() <= 64<<10 {
				bodyBufPool.Put(buf)
			}
			return nil, http.StatusBadRequest
		}
		if buf.Len() > limit {
			if buf.Cap() <= 64<<10 {
				bodyBufPool.Put(buf)
			}
			return nil, http.StatusRequestEntityTooLarge
		}
		out := make([]byte, buf.Len())
		copy(out, buf.Bytes())
		if buf.Cap() <= 64<<10 {
			bodyBufPool.Put(buf)
		}
		return out, 0
	case "deflate", "zlib":
		if len(body) >= 2 && (uint16(body[0])<<8|uint16(body[1]))%31 == 0 && (body[0]&0x0f) == 8 {
			decoder, err := zlib.NewReader(bytes.NewReader(body))
			if err == nil {
				out, tooLarge, readErr := readBoundedBody(decoder, -1, limit)
				_ = decoder.Close()
				if readErr == nil {
					if tooLarge {
						return nil, http.StatusRequestEntityTooLarge
					}
					return out, 0
				}
			}
		}
		fr := flate.NewReader(bytes.NewReader(body))
		out, tooLarge, readErr := readBoundedBody(fr, -1, limit)
		_ = fr.Close()
		if readErr != nil {
			return nil, http.StatusBadRequest
		}
		if tooLarge {
			return nil, http.StatusRequestEntityTooLarge
		}
		return out, 0
	case "br":
		br := brotli.NewReader(bytes.NewReader(body))
		out, tooLarge, readErr := readBoundedBody(io.NopCloser(br), -1, limit)
		if readErr != nil {
			return nil, http.StatusBadRequest
		}
		if tooLarge {
			return nil, http.StatusRequestEntityTooLarge
		}
		return out, 0
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, http.StatusBadRequest
		}
		defer zr.Close()
		out, tooLarge, readErr := readBoundedBody(io.NopCloser(zr), -1, limit)
		if readErr != nil {
			return nil, http.StatusBadRequest
		}
		if tooLarge {
			return nil, http.StatusRequestEntityTooLarge
		}
		return out, 0
	default:
		return nil, http.StatusUnsupportedMediaType
	}
}

// maybeUnpackHiddenMagicCompressedBody uses lowhttp magic-number semantics to unpack
// unlabelled gzip (\x1f\x8b\x08) or zstd (\x28\xb5\x2f\xfd) compressed bodies sent without
// Content-Encoding on text/JSON/form endpoints (closing hidden-compression evasion).
func maybeUnpackHiddenMagicCompressedBody(contentType, encoding string, body []byte, limit int) []byte {
	if (encoding != "" && encoding != "identity") || len(body) < 10 {
		return body
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ct, "gzip") || strings.Contains(ct, "zip") || strings.Contains(ct, "octet-stream") ||
		strings.Contains(ct, "multipart/") || strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") {
		return body
	}
	if body[0] == 0x1f && body[1] == 0x8b && body[2] == 0x08 {
		if out, code := decodeBody("gzip", body, limit); code == 0 && len(out) > 0 {
			return out
		}
	}
	if len(body) >= 4 && body[0] == 0x28 && body[1] == 0xb5 && body[2] == 0x2f && body[3] == 0xfd {
		if out, code := decodeBody("zstd", body, limit); code == 0 && len(out) > 0 {
			return out
		}
	}
	return body
}

// MatchWhitelist evaluates the P0 Bypass WhitelistPolicy against an incoming request.
func (e *Engine) MatchWhitelist(clientIP, host, method, rawURIOrPath string) (bool, p.WhitelistScope, string) {
	if e == nil {
		return false, "", ""
	}
	snap := e.snapshot.Load()
	if snap == nil || snap.whitelist == nil {
		return false, "", ""
	}
	return snap.whitelist.Match(clientIP, host, method, rawURIOrPath)
}

// RecordWhitelistHit increments the P0 whitelist pass-through audit counter.
func (e *Engine) RecordWhitelistHit() {
	if e != nil {
		e.whitelistHits.Add(1)
	}
}

func detectProtocolFramingOrCharsetAnomaly(r *http.Request, body []byte, mp *firetpl.MultipartView, bodyTruncated bool) (ruleID, reason string, blocked bool) {
	if r == nil {
		return "", "", false
	}
	// 1. Conflicting multiple Content-Length values (CL-CL smuggling)
	if clVals := r.Header.Values("Content-Length"); len(clVals) > 1 {
		first := strings.TrimSpace(clVals[0])
		for _, v := range clVals[1:] {
			if strings.TrimSpace(v) != first {
				return "fb-proto-http-smuggling", "HTTP 请求走私 (重复冲突 Content-Length 头)", true
			}
		}
	}
	// 2. Conflicting Content-Length + Transfer-Encoding headers
	if len(r.Header.Values("Content-Length")) > 0 && (len(r.Header.Values("Transfer-Encoding")) > 0 || len(r.TransferEncoding) > 0) {
		return "fb-proto-http-smuggling", "HTTP 请求走私 (CL-TE 冲突头)", true
	}
	// 3. Dangerous non-UTF8 / EBCDIC / UTF-7 / UTF-16 charset evasion on structured API bodies
	if ct := strings.ToLower(r.Header.Get("Content-Type")); strings.Contains(ct, "charset") {
		for _, badCS := range []string{"utf-7", "utf7", "ibm037", "cp037", "cp500", "ebcdic", "utf-16", "utf16", "utf-32", "utf32"} {
			if strings.Contains(ct, badCS) {
				return "fb-proto-charset-evasion", "高危非标字符集编码绕过尝试 (" + badCS + ")", true
			}
		}
	}
	// 4. WAFFLED malformed multipart boundary: Content-Type declared multipart/* on non-empty body, yet 0 parts parsed
	if mp != nil && mp.Malformed && len(body) > 0 && !bodyTruncated {
		return "fb-proto-waffled-multipart", "畸形 Multipart 边界结构解析二义性拦截", true
	}
	// 5. Raw chunked framing smuggled inside body with trailing pipelined restBody bytes (via yaklang codec)
	if len(body) >= 8 && (strings.Contains(strings.ToLower(r.Header.Get("Transfer-Encoding")), "chunked") || hasRawChunkTerminatorWithPipelinedRequest(body)) {
		if decoded, _, rest, err := codec.ReadHTTPChunkedDataWithFixedError(body); err == nil && len(decoded) > 0 && len(bytes.TrimSpace(rest)) > 0 {
			return "fb-proto-http-smuggling", "HTTP 分块传输尾部夹带走私流水线报文", true
		}
	}
	return "", "", false
}

func hasRawChunkTerminatorWithPipelinedRequest(body []byte) bool {
	idx := bytes.Index(body, []byte("\r\n0\r\n\r\n"))
	if idx < 0 {
		return false
	}
	tail := bytes.TrimLeft(body[idx+7:], " \t\r\n")
	for _, m := range [][]byte{[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("DELETE "), []byte("PATCH "), []byte("HEAD "), []byte("OPTIONS ")} {
		if bytes.HasPrefix(tail, m) {
			return true
		}
	}
	return false
}

func shardIndex(key string) uint32 {
	// FNV-1a 32-bit hash without heap allocation.
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return h % counterShardCount
}

func makeCounterKey(observe bool, host, ruleID string, rev int, ip string) string {
	var b strings.Builder
	b.Grow(len(host) + len(ruleID) + len(ip) + 16)
	if observe {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte(':')
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	b.WriteByte(':')
	b.WriteString(ruleID)
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(rev))
	b.WriteByte(':')
	b.WriteString(ip)
	return b.String()
}

// evictCounterLocked performs O(1) bounded randomized eviction that prefers
// expired entries first, then oldest unblocked entries, and protects actively
// blocked attackers from being evicted by spoofed-IP floods.
func evictCounterLocked(m map[string]*counter, now time.Time) {
	var (
		victimKey        string
		victimTime       time.Time
		blockedVictimKey string
		blockedTime      time.Time
		probed           int
	)
	for k, x := range m {
		probed++
		blocked := x.blockedUntil.After(now)
		if !blocked && x.window > 0 && now.Sub(x.start) >= x.window {
			delete(m, k)
			return
		}
		if !blocked {
			if victimKey == "" || x.touched.Before(victimTime) {
				victimKey = k
				victimTime = x.touched
			}
		} else {
			if blockedVictimKey == "" || x.blockedUntil.Before(blockedTime) {
				blockedVictimKey = k
				blockedTime = x.blockedUntil
			}
		}
		if probed >= counterEvictProbes && victimKey != "" {
			break
		}
	}
	if victimKey != "" {
		delete(m, victimKey)
	} else if blockedVictimKey != "" {
		delete(m, blockedVictimKey)
	}
}

// isReportedDetectionEngine reports whether engine belongs to the reported
// HTTP detection rule engines (firetpl, yak, secvec) that count toward HTTP
// traffic detection hits (blocked / observed).
func isReportedDetectionEngine(engine string) bool {
	switch engine {
	case "firetpl", "yak", "secvec":
		return true
	default:
		return false
	}
}

func (e *Engine) updateCounter(key, tag, action string, strategy p.Strategy, now time.Time) (string, int) {
	window := time.Duration(strategy.WindowSeconds) * time.Second
	if action == "rate_limit" {
		window = time.Second
	}
	shard := &e.shards[shardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	c := shard.counters[key]
	if c == nil {
		if len(shard.counters) >= maxCountersPerShard {
			evictCounterLocked(shard.counters, now)
		}
		c = &counter{ruleTag: tag, start: now, window: window}
		shard.counters[key] = c
	}
	c.touched = now
	c.window = window
	if now.Sub(c.start) >= window {
		c.start = now
		c.hits = 0
	}
	c.hits++
	if action == "rate_limit" {
		if c.hits > strategy.RatePerSecond {
			return "rate_limit", http.StatusTooManyRequests
		}
		return "pass", 0
	}
	if c.blockedUntil.After(now) || c.hits >= strategy.HitCount {
		if !c.blockedUntil.After(now) {
			c.blockedUntil = now.Add(time.Duration(strategy.BlockSeconds) * time.Second)
		}
		return "block", http.StatusForbidden
	}
	return "pass", 0
}

func safeEvalRule(match p.Predicate, input p.Sample) (matched bool, err error, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			matched = false
			panicked = true
			err = fmt.Errorf("规则执行异常：%v", r)
		}
	}()
	matched, err = match(input)
	return matched, err, false
}

func (e *Engine) recordItemFault(item compiled, nowNano int64, isProbe, panicked bool, err error) {
	e.ruleErrors.Add(1)
	if panicked {
		e.rulePanics.Add(1)
		e.recoveredPanics.Add(1)
	}
	if item.breaker != nil {
		tripped := item.breaker.recordFailure(nowNano, isProbe, e.ruleBreakerThreshold, e.ruleBreakerCooldown)
		if tripped {
			e.ruleBreakerTrips.Add(1)
		}
		if tripped || item.breaker.shouldLog(nowNano) {
			slog.Warn("protection rule isolated after evaluation fault",
				"edge", e.id, "rule", item.version.ID, "engine", item.version.Definition.Engine,
				"panicked", panicked, "tripped", tripped, "error", err)
		}
	}
}

func isStreamableRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if firetpl.IsInteractiveStreamRequest(r) {
		return true
	}
	if isMP, _ := firetpl.IsMultipartRequest(r.Header.Get("Content-Type"), nil); isMP {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct == "application/octet-stream" ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/")
}

func (e *Engine) setBodyReadDeadline(w http.ResponseWriter) {
	if e != nil && e.bodyReadTimeout > 0 && w != nil {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(e.bodyReadTimeout))
	}
}

func (e *Engine) clearBodyReadDeadline(w http.ResponseWriter) {
	if e != nil && e.bodyReadTimeout > 0 && w != nil {
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	}
}

func (e *Engine) writeOverloadResponse(w http.ResponseWriter, r *http.Request) {
	e.overloadDropped.Add(1)
	if writeGRPCBlock(w, r, http.StatusServiceUnavailable) {
		return
	}
	w.Header().Set("Retry-After", "1")
	http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

func copyCappedBytes(src []byte, limit int) []byte {
	if len(src) == 0 || limit <= 0 {
		return nil
	}
	if len(src) > limit {
		src = src[:limit]
	}
	out := make([]byte, len(src))
	copy(out, src)
	return out
}

// Serve returns true when the request was handled (blocked/error), false when
// forwarding may continue. Nginx overwrites X-Firebreak-Real-IP on every entry.
func (e *Engine) Serve(w http.ResponseWriter, r *http.Request) bool {
	return e.serve(w, r, false)
}

func (e *Engine) serve(w http.ResponseWriter, r *http.Request, observe bool) (handled bool) {
	var body, inspectionBody []byte
	var bodyTotalBytes int
	var bodyTruncated bool
	hasBody := r.Body != nil && r.Body != http.NoBody
	// HTTP/2 and HTTP/3 servers wrap empty/END_STREAM bodies in a non-nil
	// stream reader with ContentLength == 0 instead of http.NoBody; skip body
	// reservation/buffering so concurrent H2/H3 GET traffic never pins 8 MiB/req.
	if hasBody && r.ProtoMajor >= 2 && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		hasBody = false
	}
	excluded := e.excepted(r)
	ip := r.Header.Get("X-Firebreak-Real-IP")
	if net.ParseIP(ip) == nil {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	rawTarget := ""
	if r.URL != nil {
		rawTarget = r.URL.EscapedPath()
	}
	if r.RequestURI != "" && strings.HasPrefix(r.RequestURI, "/") {
		rawTarget = r.RequestURI
	}

	// P0 Bypass Whitelist: O(1) precompiled IP/CIDR + strict zero-ambiguity Host/Path check (<50 ns, 0 body read).
	if preSnap := e.snapshot.Load(); preSnap != nil && preSnap.whitelist != nil {
		if matched, _, _ := preSnap.whitelist.Match(ip, host, r.Method, rawTarget); matched {
			e.whitelistHits.Add(1)
			if rc := RequestContextFrom(r.Context()); rc != nil {
				rc.Whitelisted = true
			}
			return false
		}
	}

	// Stage 0: O(1) lock-free / sharded EdgeGuard IP quarantine short-circuit (~130 ns, 0 allocs, 0 body read).
	if !excluded {
		if preSnap := e.snapshot.Load(); preSnap != nil && preSnap.secvec != nil {
			if e.checkSecVecQuarantineStage0(w, r, ip, host, observe, preSnap.secvec, time.Now().UTC()) {
				e.inspected.Add(1)
				if observe {
					e.observed.Add(1)
				}
				return true
			}
		}
	}

	interactive := firetpl.IsInteractiveStreamRequest(r)
	liveStream := interactive && !observe && r.ContentLength <= 0
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	compressed := encoding != "" && encoding != "identity"
	peekLimit := 0
	isMPReq, _ := firetpl.IsMultipartRequest(r.Header.Get("Content-Type"), nil)
	if interactive {
		peekLimit = firetpl.DefaultInteractiveRequestPeek
	} else if isStreamableRequest(r) || (isMPReq && !compressed) {
		peekLimit = firetpl.DefaultMaxRequestPeek
		if isMPReq {
			// When bodyBudget has comfortable headroom (default 64 MiB), expand multipart peek window
			// up to MaxMultipartStreamPeek (6 MiB) so trailing form fields after multi-MB images are scanned.
			if e.bodyBudget == nil || e.bodyBudget.limit >= int64(firetpl.MaxMultipartStreamPeek)*4 {
				if r.ContentLength > int64(peekLimit) && r.ContentLength <= int64(firetpl.MaxMultipartStreamPeek) {
					peekLimit = int(r.ContentLength)
				} else if r.ContentLength < 0 || r.ContentLength > int64(firetpl.MaxMultipartStreamPeek) {
					peekLimit = firetpl.MaxMultipartStreamPeek
				}
			}
		}
	}

	if excluded && !observe {
		e.exceptionActivity.add(r.Host)
		if rc := RequestContextFrom(r.Context()); rc != nil {
			rc.BodyExcluded = true
		}
	}
	if !observe && (excluded || peekLimit == 0) && r.ContentLength > MaxBody {
		writeInputError(w, r, http.StatusRequestEntityTooLarge)
		return true
	}

	// A live stream can wait for the source's first response before sending any
	// body bytes. Apply metadata rules immediately and leave the body to the transport.
	bodyUnavailable := liveStream && hasBody
	validateExcluded := excluded && !observe && (r.ContentLength < 0 || compressed)
	if hasBody && !liveStream && (!excluded || validateExcluded) {
		if excluded {
			peekLimit = 0
		}
		res, ok := e.bodyBudget.tryAcquire(requestBodyReservation(r.ContentLength, peekLimit, compressed))
		if !ok {
			if !observe && (validateExcluded || e.overloadMode != OverloadFailOpen) {
				e.writeOverloadResponse(w, r)
				return true
			}
			bodyUnavailable = true
			if observe {
				e.observationTruncated.Add(1)
				if observer, ok := w.(*observationWriter); ok {
					observer.incomplete = true
				}
			} else {
				e.overloadPassed.Add(1)
			}
		} else {
			retained := false
			defer func() {
				if retained && !observe && !handled {
					// Decoding and inspection have finished. Only the forwarded
					// wire buffer still needs its part of the body reservation.
					if peekLimit == 0 {
						res.shrink(int64(cap(body)))
					}
					r.Body = &reservedRequestBody{ReadCloser: r.Body, release: res.release}
					return
				}
				res.release()
			}()
			e.setBodyReadDeadline(w)
			if peekLimit > 0 {
				peek, err := firetpl.PeekRequestBody(r, peekLimit)
				e.clearBodyReadDeadline(w)
				if err != nil {
					writeInputError(w, r, http.StatusBadRequest)
					return true
				}
				retained = true
				bodyTruncated = peek.Streamed
				bodyTotalBytes = len(peek.WirePeek)
				if peek.ContentLength > 0 {
					bodyTotalBytes = int(peek.ContentLength)
				}
				inspectionBody = peek.Decoded
				if len(inspectionBody) == 0 {
					inspectionBody = peek.WirePeek
				}
			} else {
				wire, tooLarge, err := readBoundedBody(r.Body, r.ContentLength, MaxBody)
				e.clearBodyReadDeadline(w)
				if err != nil {
					var maxErr *http.MaxBytesError
					if errors.As(err, &maxErr) {
						writeInputError(w, r, http.StatusRequestEntityTooLarge)
					} else {
						writeInputError(w, r, http.StatusBadRequest)
					}
					return true
				}
				if tooLarge {
					writeInputError(w, r, http.StatusRequestEntityTooLarge)
					return true
				}
				body = wire
				bodyTotalBytes = len(wire)
				if len(wire) == 0 {
					r.Body = http.NoBody
				} else {
					r.Body = io.NopCloser(bytes.NewReader(wire))
					retained = true
				}
			}
		}
	}
	bodyTruncated = bodyTruncated || bodyUnavailable
	if !observe {
		if !e.acquireSlot(r.Context()) {
			if e.overloadMode == OverloadFailOpen {
				e.overloadPassed.Add(1)
				return false
			}
			e.writeOverloadResponse(w, r)
			return true
		}
		defer func() { <-e.slots }()
	}
	curSnap := e.snapshot.Load()
	if peekLimit == 0 && len(body) > 0 {
		decoded, code := decodeBody(encoding, body, MaxBody)
		if code != 0 {
			if compressed && code == http.StatusRequestEntityTooLarge && curSnap != nil && curSnap.secvec != nil {
				curSnap.secvec.decompressedBodies.Add(1)
				curSnap.secvec.bombTruncated.Add(1)
			}
			writeInputError(w, r, code)
			return true
		}
		if compressed && curSnap != nil && curSnap.secvec != nil {
			curSnap.secvec.decompressedBodies.Add(1)
		}
		if !excluded {
			unpacked := maybeUnpackHiddenMagicCompressedBody(r.Header.Get("Content-Type"), encoding, decoded, MaxBody)
			if !compressed && len(unpacked) != len(decoded) && curSnap != nil && curSnap.secvec != nil {
				curSnap.secvec.decompressedBodies.Add(1)
			}
			inspectionBody = unpacked
		}
	} else if !excluded && len(inspectionBody) > 0 {
		unpacked := maybeUnpackHiddenMagicCompressedBody(r.Header.Get("Content-Type"), encoding, inspectionBody, MaxBody)
		if len(unpacked) != len(inspectionBody) && curSnap != nil && curSnap.secvec != nil {
			curSnap.secvec.decompressedBodies.Add(1)
		}
		inspectionBody = unpacked
	}

	sample := p.SampleFromHTTPRequest(r, ip, inspectionBody)
	var multipartView *firetpl.MultipartView
	if isMP, _ := firetpl.IsMultipartRequest(sample.ContentType(), inspectionBody); isMP {
		multipartView = firetpl.InspectMultipart(sample.ContentType(), inspectionBody, firetpl.MaxMultipartInspectBytes)
	}

	rawWireBuf := acquireWireScanBuf()
	defer releaseWireScanBuf(rawWireBuf)
	var rawWire []byte
	if err := p.WriteRawHTTPPacket(rawWireBuf, sample); err == nil {
		rawWire = rawWireBuf.Bytes()
	}

	e.inspected.Add(1)
	if observe {
		e.observed.Add(1)
	}
	snap := e.snapshot.Load()
	rc := RequestContextFrom(r.Context())
	if rc != nil {
		if rc.StartedAt.IsZero() {
			rc.StartedAt = time.Now().UTC()
		}
		rc.Host = host
		rc.ClientIP = ip
		rc.OriginalProto = p.DetectHTTPProto(r)
		reqSampleCopy := sample
		reqSampleCopy.Body = ""
		rc.ReqSample = reqSampleCopy
		rc.ReqBodyTotalBytes = bodyTotalBytes
		rc.ReqBodyTruncated = bodyTruncated
		rc.Multipart = multipartView
		if rc.ExpectResponseHook && !excluded && snap != nil && ((snap.prefilter != nil && snap.prefilter.HasActiveResponse) || snap.secvec != nil) {
			rc.ReqRawWire = copyCappedBytes(rawWire, 16<<10)
			rc.ReqBodyBytes = copyCappedBytes(inspectionBody, p.MaxEvidenceBodyBytes)
		} else {
			rc.ReqRawWire = nil
			rc.ReqBodyBytes = nil
		}
	}

	var ftReqIn *firetpl.RequestInput
	if snap == nil || (len(snap.compiled) == 0 && snap.secvec == nil) {
		return false
	}
	items := snap.compiled
	now := time.Now().UTC()
	nowNano := now.UnixNano()
	underPressure := e.memMonitor != nil && e.memMonitor.underPressure(nowNano)

	redactMode := "mask"
	if snap.policy.Evidence.RedactMode != "" {
		redactMode = snap.policy.Evidence.RedactMode
	}

	broadObserveOnly := snap.policy.SecVec != nil && snap.policy.SecVec.BroadRegexObserveOnly
	authenticDocChecked := false
	authenticDocOK := false
	checkAuthenticDoc := func() bool {
		if !authenticDocChecked {
			authenticDocChecked = true
			authenticDocOK = !excluded && len(inspectionBody) >= 48 && r.URL.RawQuery == "" && isAuthenticRuleOrConfigRequest(inspectionBody)
		}
		return authenticDocOK
	}

	isShadowDiff := snap.secvec != nil && snap.secvec.cfg.EffectiveMode() == p.SecVecModeShadowDiff
	groupARegexHit := false
	if isShadowDiff {
		_, svShadowHit, _ := e.evaluateSecVecRequestStage2(
			w, r, rc, sample, rawWire, inspectionBody, multipartView,
			bodyTotalBytes, bodyTruncated, excluded, underPressure, observe,
			redactMode, snap.policy.Evidence, snap.secvec, now,
		)
		defer func() {
			switch {
			case groupARegexHit && svShadowHit:
				snap.secvec.shadowAgree.Add(1)
			case groupARegexHit && !svShadowHit:
				snap.secvec.shadowFPFiltered.Add(1)
			case !groupARegexHit && svShadowHit:
				snap.secvec.shadowNovel.Add(1)
			}
		}()
	}

	var candidateIndices []int
	var reqFastHits map[int]firetpl.FastPatternHit
	if len(items) > 0 {
		if snap.prefilter != nil {
			var normBuf []byte
			teHdr := sample.Header("Transfer-Encoding")
			if (snap.prefilter.NeedsNormReqScan && (strings.ContainsAny(sample.Path, "%+&") || strings.ContainsAny(sample.Query, "%+&") || strings.ContainsAny(sample.Body, "%+&") || multipartView != nil)) || teHdr != "" {
				var nb strings.Builder
				if teHdr != "" {
					nb.WriteString("Transfer-Encoding: ")
					nb.WriteString(teHdr)
					nb.WriteByte('\n')
				}
				if snap.prefilter.NeedsNormReqScan && (strings.ContainsAny(sample.Path, "%+&") || strings.ContainsAny(sample.Query, "%+&") || strings.ContainsAny(sample.Body, "%+&") || multipartView != nil) {
					pathNorm := p.NormalizeHTTP(p.Sample{Path: sample.Path, Query: sample.Query, Body: sample.Body})
					nb.WriteString(pathNorm.Path)
					nb.WriteByte('\n')
					nb.WriteString(pathNorm.Query)
					nb.WriteByte('\n')
					nb.WriteString(pathNorm.Body)
					if multipartView != nil && multipartView.CombinedRaw != "" {
						nb.WriteByte('\n')
						nb.WriteString(multipartView.CombinedRaw)
					}
				}
				normBuf = []byte(nb.String())
			}
			candidateIndices, reqFastHits = snap.prefilter.Req.Scan(rawWire, normBuf)
		} else {
			candidateIndices = make([]int, len(items))
			for i := range items {
				candidateIndices[i] = i
			}
		}
	}

	for _, idx := range candidateIndices {
		if idx < 0 || idx >= len(items) {
			continue
		}
		item := items[idx]
		v := item.version
		d := v.Definition
		if v.ExpiresAt != nil && !v.ExpiresAt.After(now) {
			continue
		}
		allowed, isProbe := true, false
		if item.breaker != nil {
			allowed, isProbe = item.breaker.allow(nowNano)
			if !allowed {
				continue
			}
		}

		// FireTpl execution path (with Request+Response dual support, custom frequency, and forensics).
		if d.Engine == "firetpl" && item.firetpl != nil {
			if item.channelMode != firetpl.ChannelRequestOnly && item.channelMode != firetpl.ChannelDual {
				continue
			}
			if ftReqIn == nil {
				ftReqIn = p.SampleToFireTplRequest(sample, multipartView)
				ftReqIn.BodyExcluded = excluded || bodyUnavailable
			}
			evalRes, evalErr, panicked := safeEvalFireTplRequest(item.firetpl, ftReqIn)
			if evalErr != nil {
				e.recordItemFault(item, nowNano, isProbe, panicked, evalErr)
				continue
			}
			if item.breaker != nil {
				item.breaker.recordSuccess(isProbe)
			}
			if !evalRes.Matched {
				continue
			}
			if p.IsBroadSingleChannelRegexBuiltin(v.ID) && checkAuthenticDoc() {
				if snap.secvec != nil {
					snap.secvec.benignSuppressed.Add(1)
				}
				continue
			}
			if isShadowDiff && p.IsSecVecRetiredRegexBuiltin(v.ID) {
				groupARegexHit = true
			}
			var fastHitPtr *firetpl.FastPatternHit
			if hit, ok := reqFastHits[idx]; ok {
				hCopy := hit
				fastHitPtr = &hCopy
			}
			if item.channelMode == firetpl.ChannelDual {
				if rc != nil {
					rc.PendingDual = append(rc.PendingDual, PendingDualRule{
						RuleIndex:         idx,
						RuleID:            v.ID,
						Revision:          v.Revision,
						FastHit:           fastHitPtr,
						Clauses:           evalRes.Clauses,
						ExtractedVars:     evalRes.ExtractedVars,
						TransformsApplied: evalRes.TransformsApplied,
					})
				}
				continue
			}

			tpl := item.firetpl.Template
			effObserve := observe || tpl.Mitigation.Mode == "observe" || d.Action == "observe" || (broadObserveOnly && p.IsBroadSingleChannelRegexBuiltin(v.ID))
			decision := d.Action
			if decision == "" {
				decision = tpl.Mitigation.Action
			}
			strategyLabel := decision
			code := 0
			var freqSnap *p.EvidenceFrequencySnapshot
			if tpl.Frequency != nil && tpl.Frequency.Enabled && tpl.Frequency.Stage == "request" {
				freqDec, fs, freqCode := e.evalFireTplFrequency(
					tpl.Frequency, tpl.Mitigation, effObserve,
					host, v.ID, v.Revision, ip, sample.Path,
					r.Header, evalRes.ExtractedVars, now,
				)
				freqSnap = fs
				if freqDec == "pass" {
					continue
				}
				decision = freqDec
				code = freqCode
			} else if decision == "threshold" || decision == "rate_limit" {
				key := makeCounterKey(effObserve, host, v.ID, v.Revision, ip)
				decision, code = e.updateCounter(key, ruleTag(v.ID, v.Revision), decision, d.Strategy, now)
				if decision == "pass" {
					continue
				}
			} else if decision == "block" || decision == "ban_ip" {
				code = tpl.Mitigation.StatusCode
				if code == 0 {
					code = http.StatusForbidden
				}
			}

			wouldDecision := ""
			modeStr := "enforce"
			if effObserve {
				modeStr = "observe"
				wouldDecision = decision
				decision = "observe"
			}
			willBlockNow := !effObserve && code > 0
			keepEvidence := e.damper.keepEvidence(v.ID, ip, modeStr, now)
			if rc != nil {
				rc.Matched.Store(true)
				rc.ReportedHit.Store(true)
				if willBlockNow {
					rc.ReportedBlocked.Store(true)
				}
			}
			if marker, ok := w.(interface{ FirebreakReportedHit() }); ok {
				marker.FirebreakReportedHit()
			} else if marker, ok := w.(interface{ FirebreakMatched() }); ok {
				marker.FirebreakMatched()
			}

			matchID := uuid.NewString()
			var fpHits []p.EvidenceFastPatternHit
			if fastHitPtr != nil {
				fpHits = []p.EvidenceFastPatternHit{{
					Channel: fastHitPtr.Channel, Pattern: fastHitPtr.Pattern, Part: fastHitPtr.Part, Offset: fastHitPtr.Offset,
				}}
			}
			clauses := make([]p.EvidenceMatchedClause, 0, len(evalRes.Clauses))
			for _, c := range evalRes.Clauses {
				clauses = append(clauses, p.EvidenceMatchedClause{
					Channel: c.Channel, Name: c.Name, Type: c.Type, Part: c.Part,
					Pattern: c.Pattern, Snippet: c.Snippet, OffsetStart: c.OffsetStart, OffsetEnd: c.OffsetEnd,
				})
			}
			logged := p.Sample{IP: ip, Host: host, Path: r.URL.EscapedPath(), Method: r.Method}
			if len(logged.Path) > 512 {
				logged.Path = logged.Path[:512]
			}
			var ev *p.HTTPEvidence
			if keepEvidence && !underPressure {
				forensics := p.EvidenceMatchForensics{
					Engine:            d.Engine,
					RuleID:            v.ID,
					Revision:          v.Revision,
					Phase:             "request",
					Decision:          decision,
					WouldDecision:     wouldDecision,
					FastPatternHits:   fpHits,
					TransformsApplied: evalRes.TransformsApplied,
					MatchedClauses:    clauses,
					ExtractedVars:     evalRes.ExtractedVars,
					FrequencySnapshot: freqSnap,
				}
				evCfg := snap.policy.Evidence
				evCfg.Disabled = evCfg.Disabled || excluded
				ev = BuildRequestEvidence(evCfg, rc, r, sample, rawWire, inspectionBody, bodyTotalBytes, bodyTruncated, forensics)
				if ev != nil {
					ev.TraceID = matchID
				}
			}
			event := p.Match{
				RequestAtMs:   requestStartedMs(rc),
				MetadataOnly:  excluded || !keepEvidence || underPressure,
				Mode:          modeStr,
				WouldDecision: wouldDecision,
				ID:            matchID,
				RuleID:        v.ID,
				Revision:      v.Revision,
				EdgeID:        e.id,
				At:            now,
				Sample:        logged,
				Decision:      decision,
				Engine:        d.Engine,
				Severity:      d.Severity,
				StrategyLabel: strategyLabel,
				Reason:        d.Name,
				Diagnostics:   d.Diagnostics,
			}
			if !excluded && !willBlockNow && rc != nil && rc.ExpectResponseHook {
				rc.mu.Lock()
				rc.PendingBackfill = append(rc.PendingBackfill, PendingObserveMatch{
					Match:    event,
					Evidence: ev,
					Blocked:  code > 0,
					Observe:  effObserve,
				})
				rc.mu.Unlock()
				continue
			}
			if ev != nil {
				if willBlockNow {
					ev.HTTPResponse = p.EvidenceHTTPResponse{
						Present:         true,
						Source:          "waf",
						StatusCode:      code,
						RewrittenByWAF:  true,
						FinalStatusCode: code,
					}
				}
				event.Evidence = finalizeEvidenceBlob(ev, redactMode)
				if len(event.Evidence) > 0 {
					event.EvidenceID = matchID
				}
			}
			e.recordEvent(event, code > 0, effObserve)
			// The shadow worker records a would-block outcome without writing a response.
			if willBlockNow || (observe && code > 0) {
				if marker, ok := w.(interface{ FirebreakDecision(string, string) }); ok {
					marker.FirebreakDecision(v.ID, event.ID)
				}
			}
			if willBlockNow {
				if marker, ok := w.(interface{ FirebreakReportedBlock() }); ok {
					marker.FirebreakReportedBlock()
				}
				e.writeFireTplBlockResponse(w, r, code, item.defaultBlockPage, tpl.Mitigation)
				return true
			}
			continue
		}

		// Suricata / Yak request execution path.
		matched, err, panicked := safeEvalRule(item.match, sample)
		if err != nil {
			e.recordItemFault(item, nowNano, isProbe, panicked, err)
			continue
		}
		if item.breaker != nil {
			item.breaker.recordSuccess(isProbe)
		}
		if !matched {
			continue
		}
		decision, code := d.Action, 0
		if d.Action == "threshold" || d.Action == "rate_limit" {
			key := makeCounterKey(observe, host, v.ID, v.Revision, ip)
			decision, code = e.updateCounter(key, ruleTag(v.ID, v.Revision), d.Action, d.Strategy, now)
			if decision == "pass" {
				continue
			}
		} else if d.Action == "block" {
			code = http.StatusForbidden
		}
		logged := p.Sample{IP: ip, Host: host, Path: r.URL.EscapedPath(), Method: r.Method} // No query, credentials, or body retained.
		if len(logged.Path) > 512 {
			logged.Path = logged.Path[:512]
		}
		wouldDecision := ""
		mode := "enforce"
		if observe {
			mode = "observe"
			wouldDecision = decision
			decision = "observe"
		}
		willBlockNow := code > 0 && !observe
		reportHit := isReportedDetectionEngine(d.Engine)
		if rc != nil {
			rc.Matched.Store(true)
			if reportHit {
				rc.ReportedHit.Store(true)
				if willBlockNow {
					rc.ReportedBlocked.Store(true)
				}
			}
		}
		if reportHit {
			if marker, ok := w.(interface{ FirebreakReportedHit() }); ok {
				marker.FirebreakReportedHit()
			} else if marker, ok := w.(interface{ FirebreakMatched() }); ok {
				marker.FirebreakMatched()
			}
		} else if marker, ok := w.(interface{ FirebreakMatched() }); ok {
			marker.FirebreakMatched()
		}
		keepEvidence := e.damper.keepEvidence(v.ID, ip, mode, now)
		matchID := uuid.NewString()
		var fpHits []p.EvidenceFastPatternHit
		if hit, ok := reqFastHits[idx]; ok {
			fpHits = []p.EvidenceFastPatternHit{{
				Channel: hit.Channel, Pattern: hit.Pattern, Part: hit.Part, Offset: hit.Offset,
			}}
		}
		var ev *p.HTTPEvidence
		if keepEvidence && !underPressure && !excluded && !snap.policy.Evidence.Disabled && (d.Engine == "suricata" || d.Diagnostics.Level == "request") {
			forensics := p.EvidenceMatchForensics{
				Engine:          d.Engine,
				RuleID:          v.ID,
				Revision:        v.Revision,
				Phase:           "request",
				Decision:        decision,
				WouldDecision:   wouldDecision,
				FastPatternHits: fpHits,
				SuricataDetails: item.suricataDetails,
			}
			ev = BuildRequestEvidence(snap.policy.Evidence, rc, r, sample, rawWire, inspectionBody, bodyTotalBytes, bodyTruncated, forensics)
			if ev != nil {
				ev.TraceID = matchID
			}
		}
		event := p.Match{RequestAtMs: requestStartedMs(rc), MetadataOnly: excluded || !keepEvidence || underPressure, Mode: mode, WouldDecision: wouldDecision, ID: matchID, RuleID: v.ID, Revision: v.Revision, EdgeID: e.id, At: now, Sample: logged, Decision: decision, Engine: d.Engine, Severity: d.Severity, StrategyLabel: d.Action, Reason: d.Name, Diagnostics: d.Diagnostics}

		if !willBlockNow && rc != nil && rc.ExpectResponseHook && ev != nil {
			rc.mu.Lock()
			rc.PendingBackfill = append(rc.PendingBackfill, PendingObserveMatch{
				Match:    event,
				Evidence: ev,
				Blocked:  code > 0,
				Observe:  observe,
			})
			rc.mu.Unlock()
			continue
		}
		if ev != nil {
			if willBlockNow {
				ev.HTTPResponse = p.EvidenceHTTPResponse{
					Present:         true,
					Source:          "waf",
					StatusCode:      code,
					RewrittenByWAF:  true,
					FinalStatusCode: code,
				}
			}
			event.Evidence = finalizeEvidenceBlob(ev, redactMode)
			if len(event.Evidence) > 0 {
				event.EvidenceID = matchID
			}
		}
		e.recordEvent(event, code > 0, observe)
		if code > 0 {
			if marker, ok := w.(interface{ FirebreakDecision(string, string) }); ok {
				marker.FirebreakDecision(v.ID, event.ID)
			}
			if reportHit && willBlockNow {
				if marker, ok := w.(interface{ FirebreakReportedBlock() }); ok {
					marker.FirebreakReportedBlock()
				}
			}
			if observe {
				http.Error(w, http.StatusText(code), code)
			} else {
				e.writeGenericBlockResponse(w, r, code)
			}
			return true
		}
	}

	// L0/P2 lowhttp anti-smuggling, dangerous charset, & WAFFLED malformed-multipart protocol compliance guard.
	// Evaluated right after explicit P2 FireTpl/Suricata/Yak rules so CVE-specific rules (e.g. Struts2 CVE-2017-5638)
	// take attribution priority while protocol-differential anomalies are still blocked synchronously before origin.
	if !excluded && len(items) > 0 {
		if protoRuleID, protoReason, protoBlocked := detectProtocolFramingOrCharsetAnomaly(r, inspectionBody, multipartView, bodyTruncated); protoBlocked {
			logged := p.Sample{IP: ip, Host: host, Path: r.URL.EscapedPath(), Method: r.Method}
			if len(logged.Path) > 512 {
				logged.Path = logged.Path[:512]
			}
			modeStr := "enforce"
			decision := "block"
			wouldDec := ""
			if observe {
				modeStr = "observe"
				decision = "observe"
				wouldDec = "block"
			}
			event := p.Match{
				RequestAtMs:   requestStartedMs(rc),
				MetadataOnly:  true,
				Mode:          modeStr,
				WouldDecision: wouldDec,
				ID:            uuid.NewString(),
				RuleID:        protoRuleID,
				Revision:      1,
				EdgeID:        e.id,
				At:            now,
				Sample:        logged,
				Decision:      decision,
				Engine:        "firetpl",
				Severity:      "critical",
				StrategyLabel: "block",
				Reason:        protoReason,
			}
			if rc != nil {
				rc.Matched.Store(true)
				rc.ReportedHit.Store(true)
				if !observe {
					rc.ReportedBlocked.Store(true)
				}
			}
			if marker, ok := w.(interface{ FirebreakReportedHit() }); ok {
				marker.FirebreakReportedHit()
			} else if marker, ok := w.(interface{ FirebreakMatched() }); ok {
				marker.FirebreakMatched()
			}
			e.recordEvent(event, true, observe)
			if marker, ok := w.(interface{ FirebreakDecision(string, string) }); ok {
				marker.FirebreakDecision(protoRuleID, event.ID)
			}
			if !observe {
				if marker, ok := w.(interface{ FirebreakReportedBlock() }); ok {
					marker.FirebreakReportedBlock()
				}
				w.Header().Set("Connection", "close")
				writeInputError(w, r, http.StatusBadRequest)
				return true
			}
		}
	}

	// Stage 2: secvec EdgeGuard + CascadeFunnel (64d -> 128d) semantic payload & sliding-window IP inspection.
	if snap.secvec != nil && !isShadowDiff {
		blocked, _, _ := e.evaluateSecVecRequestStage2(
			w, r, rc, sample, rawWire, inspectionBody, multipartView,
			bodyTotalBytes, bodyTruncated, excluded, underPressure, observe,
			redactMode, snap.policy.Evidence, snap.secvec, now,
		)
		if blocked {
			e.writeGenericBlockResponse(w, r, http.StatusForbidden)
			return true
		}
	}
	return false
}

func safeEvalFireTplRequest(ct *firetpl.CompiledTemplate, in *firetpl.RequestInput) (res firetpl.EvalResult, err error, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			res = firetpl.EvalResult{}
			panicked = true
			err = fmt.Errorf("FireTpl 执行异常：%v", r)
		}
	}()
	res, err = ct.EvalRequest(in)
	return res, err, false
}

// RecordEvent records an external gateway enforcement event (such as site
// shield or auto-punishment) into the bounded match history and outbox sink.
func (e *Engine) RecordEvent(event p.Match, blocked bool) {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.EdgeID == "" {
		event.EdgeID = e.id
	}
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.Revision < 1 {
		event.Revision = 1
	}
	if event.Diagnostics.Level == "" {
		event.Diagnostics.Level = "summary"
	}
	// Strip body/raw/headers so privacy invariants remain enforced on telemetry.
	event.Sample = p.Sample{
		IP:     event.Sample.IP,
		Host:   event.Sample.Host,
		Path:   event.Sample.Path,
		Method: event.Sample.Method,
	}
	if len(event.Sample.Path) > 512 {
		event.Sample.Path = event.Sample.Path[:512]
	}
	if (event.Engine == "shield" || event.Engine == "punishment" || event.Engine == "blacklist") && e.Exceptions().Matches(event.Sample.Host, event.Sample.Method, event.Sample.Path) {
		event.MetadataOnly = true
	}
	e.recordEvent(event, blocked, event.Mode == "observe")
}

func (e *Engine) writeFireTplBlockResponse(w http.ResponseWriter, r *http.Request, code int, defaultPage bool, mit firetpl.MitigationSpec) {
	if writeGRPCBlock(w, r, code) {
		return
	}
	for hk, hv := range mit.ResponseHeaders {
		w.Header().Set(hk, hv)
	}
	w.Header().Set("Cache-Control", "no-store")
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	if defaultPage && blockpage.Write(w, r, code) {
		return
	}
	msg := mit.ResponseBody
	if msg == "" {
		msg = http.StatusText(code)
	}
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg))
}

func (e *Engine) writeGenericBlockResponse(w http.ResponseWriter, r *http.Request, code int) {
	if writeGRPCBlock(w, r, code) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	if !blockpage.Write(w, r, code) {
		http.Error(w, http.StatusText(code), code)
	}
}

func (e *Engine) recordEvent(event p.Match, blocked, observe bool) {
	sink := e.recordMatch(event)
	if blocked {
		if observe {
			e.wouldBlock.Add(1)
		} else {
			e.blocked.Add(1)
		}
	}
	e.dispatchSink(sink, event)
}
