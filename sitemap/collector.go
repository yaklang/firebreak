package sitemap

import (
	"math"
	"math/bits"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	adaptiveSamplingThreshold = 4096
	adaptiveSamplingStep      = 16
	maxObserveQueryLen        = 2048
	MaxTotalEndpoints         = 2048
	MaxKnownStructPerSite     = 512
	MaxDrainBytes             = 96 << 10
	steadyDrainInterval       = 120 * time.Second
	taintTTL                  = 20 * time.Minute
	clientErrWindow           = 60 * time.Second
	clientErrTaintThreshold   = 6
	maxTrackedIPState         = 4096
	maxNewEndpointsPerIP      = 12
)

type siteClient struct {
	host string
	ip   string
}

type ipState struct {
	errWinStart  time.Time
	errCount     int
	taintedUntil time.Time
}

type paramAcc struct {
	location   ParamLocation
	name       string
	typeCounts map[ParamType]uint64
	minLen     int
	maxLen     int
	samples    []string
	hits       uint64
}

type endpointAcc struct {
	method        string
	canonicalPath string
	segments      []DeltaSegment
	queryParams   map[string]*paramAcc
	matrixParams  map[int]map[string]*paramAcc
	hits          uint64
	ipBits        [4]uint64 // 256-bit linear-counting distinct-IP sketch (32B, 0 allocs)
	structKnown   bool
}

func (ep *endpointAcc) addIPBit(h uint64) {
	bit := h & 255
	ep.ipBits[bit>>6] |= 1 << (bit & 63)
}

func linearCountingEstimate(b [4]uint64) int {
	pop := bits.OnesCount64(b[0]) + bits.OnesCount64(b[1]) + bits.OnesCount64(b[2]) + bits.OnesCount64(b[3])
	if pop <= 0 {
		return 0
	}
	if pop >= 256 {
		return 1420
	}
	est := int(math.Round(-256.0 * math.Log(float64(256-pop)/256.0)))
	if est < 1 {
		return 1
	}
	return est
}

type fastPathSlot struct {
	sig uint64
	ep  *endpointAcc
}

type siteAcc struct {
	windowStart    time.Time
	endpoints      map[string]*endpointAcc
	fastCache      [64]fastPathSlot
	knownStruct    map[uint64]struct{}
	hasNewStruct   bool
	windowObserved uint64
	lastDrained    time.Time
	ipNewEndpoints map[string]int
}

// Collector aggregates clean, bounded HTTP structure deltas per site in memory
// using O(1) static asset filtering, a lock-guarded direct-mapped fast path,
// 256-bit linear-counting IP sketches, per-site source filtering and adaptive
// burst sampling.
type Collector struct {
	mu             sync.Mutex
	sites          map[string]*siteAcc
	ipStates       map[siteClient]*ipState
	totalEndpoints int
	windowOps      atomic.Uint64
	dirty          atomic.Bool
}

func NewCollector() *Collector {
	return &Collector{
		sites:    map[string]*siteAcc{},
		ipStates: map[siteClient]*ipState{},
	}
}

// RecordSuspiciousIP excludes subsequent observations for the same site and source.
func (c *Collector) RecordSuspiciousIP(host, clientIP string, now time.Time) {
	source := siteClient{CanonicalHost(host), clientIP}
	if c == nil || source.host == "" || source.ip == "" || !c.mu.TryLock() {
		return
	}
	c.taintIPLocked(source, now)
	c.mu.Unlock()
}

func (c *Collector) ensureIPStateLocked(source siteClient, now time.Time) *ipState {
	if c.ipStates == nil {
		c.ipStates = map[siteClient]*ipState{}
	}
	if st := c.ipStates[source]; st != nil {
		return st
	}
	if len(c.ipStates) >= maxTrackedIPState {
		// Bound the insertion cost on the request path even when all entries
		// are still active. Losing an old hint cannot admit the current match.
		for key := range c.ipStates {
			delete(c.ipStates, key)
			break
		}
	}
	st := &ipState{errWinStart: now}
	c.ipStates[source] = st
	return st
}

func (c *Collector) taintIPLocked(source siteClient, now time.Time) {
	if source.ip == "" {
		return
	}
	c.ensureIPStateLocked(source, now).taintedUntil = now.Add(taintTTL)
}

func (c *Collector) recordClientErrorLocked(source siteClient, now time.Time) {
	if source.ip == "" {
		return
	}
	st := c.ensureIPStateLocked(source, now)
	if st.errWinStart.IsZero() || now.Sub(st.errWinStart) > clientErrWindow {
		st.errWinStart = now
		st.errCount = 1
		return
	}
	st.errCount++
	if st.errCount >= clientErrTaintThreshold {
		st.taintedUntil = now.Add(taintTTL)
	}
}

func (c *Collector) isTaintedLocked(source siteClient, now time.Time) bool {
	st := c.ipStates[source]
	return st != nil && now.Before(st.taintedUntil)
}

func (c *Collector) getOrCreateSiteLocked(normHost string, now time.Time) *siteAcc {
	sa := c.sites[normHost]
	if sa == nil {
		if len(c.sites) >= MaxLearningSites {
			return nil
		}
		sa = &siteAcc{
			windowStart: now,
			endpoints:   map[string]*endpointAcc{},
			knownStruct: map[uint64]struct{}{},
		}
		c.sites[normHost] = sa
	}
	return sa
}

// Observe records clean, successful HTTP structure within the site's learning policy.
func (c *Collector) Observe(policy *LearningPolicy, host, method, rawPath, rawQuery, clientIP string, status int, blocked bool, now time.Time) {
	if c == nil || policy == nil {
		return
	}
	normHost := CanonicalHost(host)
	cfg, ok := policy.Active(normHost, now)
	if !ok {
		return
	}
	source := siteClient{normHost, clientIP}
	if blocked {
		c.RecordSuspiciousIP(normHost, clientIP, now)
		return
	}
	if status >= 400 && status < 500 {
		if c.mu.TryLock() {
			c.recordClientErrorLocked(source, now)
			c.mu.Unlock()
		}
		return
	}
	if status < 200 || status >= 300 || isStaticAssetPath(rawPath) {
		return
	}
	if IsSuspiciousPath(rawPath) {
		c.RecordSuspiciousIP(normHost, clientIP, now)
		return
	}
	if len(rawQuery) > maxObserveQueryLen {
		rawQuery = rawQuery[:maxObserveQueryLen]
	}

	weight := uint64(1)
	ops := c.windowOps.Add(1)
	if ops > adaptiveSamplingThreshold {
		if (ops & (adaptiveSamplingStep - 1)) != 0 {
			return
		}
		weight = adaptiveSamplingStep
	}
	if cfg.SampleRate < 1.0 {
		if sampleHash(clientIP, rawPath)%1000 >= uint64(cfg.SampleRate*1000) {
			return
		}
	}
	normMethod := normalizeMethodFast(method)

	fastEligible := rawQuery == "" && strings.IndexByte(rawPath, ';') < 0
	var rawSig uint64
	if fastEligible {
		rawSig = sampleHash(normMethod, rawPath)
	}

	if !c.mu.TryLock() {
		return
	}
	if c.isTaintedLocked(source, now) {
		c.mu.Unlock()
		return
	}
	if sa := c.sites[normHost]; sa != nil {
		sa.windowObserved++
		if fastEligible {
			slot := &sa.fastCache[rawSig&63]
			if slot.sig == rawSig && slot.ep != nil {
				c.dirty.Store(true)
				slot.ep.hits += weight
				if clientIP != "" {
					slot.ep.addIPBit(sampleHash(clientIP, normHost))
				}
				c.mu.Unlock()
				return
			}
		}
		if weight == 1 && len(sa.endpoints) >= 32 {
			if sa.windowObserved > 2048 {
				if (sa.windowObserved & 15) != 0 {
					c.mu.Unlock()
					return
				}
				weight = 16
			} else if sa.windowObserved > 256 {
				if (sa.windowObserved & 3) != 0 {
					c.mu.Unlock()
					return
				}
				weight = 4
			}
		}
	}
	c.mu.Unlock()

	tok := TokenizeURL(rawPath, rawQuery)
	if tok.CanonicalPath == "" {
		return
	}
	for _, seg := range tok.Segments {
		if IsSuspiciousSegment(seg.Key) || IsSuspiciousSegment(seg.RawPrimary) {
			c.RecordSuspiciousIP(normHost, clientIP, now)
			return
		}
		for _, mp := range seg.MatrixParams {
			if IsSuspiciousParam(mp.Name, mp.Value) {
				c.RecordSuspiciousIP(normHost, clientIP, now)
				return
			}
		}
	}
	for _, qp := range tok.QueryParams {
		if IsSuspiciousParam(qp.Name, qp.Value) {
			c.RecordSuspiciousIP(normHost, clientIP, now)
			return
		}
	}
	epKey := normMethod + " " + tok.CanonicalPath

	if !c.mu.TryLock() {
		return
	}
	defer c.mu.Unlock()

	if c.isTaintedLocked(source, now) {
		return
	}
	sa := c.getOrCreateSiteLocked(normHost, now)
	if sa == nil {
		return
	}
	ep := sa.endpoints[epKey]
	if ep == nil {
		if clientIP != "" {
			if sa.ipNewEndpoints == nil {
				sa.ipNewEndpoints = map[string]int{}
			}
			if len(sa.ipNewEndpoints) < 128 || sa.ipNewEndpoints[clientIP] > 0 {
				sa.ipNewEndpoints[clientIP]++
				if sa.ipNewEndpoints[clientIP] > maxNewEndpointsPerIP {
					c.taintIPLocked(source, now)
					return
				}
			}
		}
		if len(sa.endpoints) >= cfg.MaxEndpoints || c.totalEndpoints >= MaxTotalEndpoints {
			return
		}
		epSig := sampleHash(epKey, "")
		_, known := sa.knownStruct[epSig]
		if !known {
			if len(sa.knownStruct) < MaxKnownStructPerSite {
				sa.knownStruct[epSig] = struct{}{}
			}
			sa.hasNewStruct = true
		}
		segs := make([]DeltaSegment, len(tok.Segments))
		for i, seg := range tok.Segments {
			segs[i] = DeltaSegment{
				Kind:         seg.Kind,
				Key:          seg.Key,
				RawSample:    RedactSample(seg.RawPrimary, seg.InferredType),
				InferredType: seg.InferredType,
			}
		}
		ep = &endpointAcc{
			method:        normMethod,
			canonicalPath: tok.CanonicalPath,
			segments:      segs,
			queryParams:   map[string]*paramAcc{},
			matrixParams:  map[int]map[string]*paramAcc{},
			structKnown:   known,
		}
		sa.endpoints[epKey] = ep
		c.totalEndpoints++
	}
	if fastEligible {
		sa.fastCache[rawSig&63] = fastPathSlot{sig: rawSig, ep: ep}
	}
	c.dirty.Store(true)
	ep.hits += weight
	if clientIP != "" {
		ep.addIPBit(sampleHash(clientIP, normHost))
	}

	sampleCap := MaxParamSamples
	if ep.structKnown {
		sampleCap = 2
	}

	for i, seg := range tok.Segments {
		if len(seg.MatrixParams) == 0 {
			continue
		}
		mpMap := ep.matrixParams[i]
		if mpMap == nil {
			mpMap = map[string]*paramAcc{}
			ep.matrixParams[i] = mpMap
		}
		for _, mp := range seg.MatrixParams {
			recordParamAcc(sa, epKey, mpMap, mp, MaxDeltaParams, sampleCap, weight)
		}
	}
	for _, qp := range tok.QueryParams {
		recordParamAcc(sa, epKey, ep.queryParams, qp, MaxDeltaParams, sampleCap, weight)
	}
}

// Drain snapshots and resets accumulated deltas using a change-driven cadence:
// newly discovered routes/parameters drain every minInterval, whereas unchanged
// steady-state hit counts drain every steadyDrainInterval (120s), bounded by MaxDrainBytes.
func (c *Collector) Drain(now time.Time, minInterval time.Duration) []SiteDelta {
	if c == nil {
		return nil
	}
	if !c.dirty.Load() {
		c.windowOps.Store(0)
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.windowOps.Store(0)

	var out []SiteDelta
	estBytes := 0
	hasRemaining := false
	for host, sa := range c.sites {
		if len(sa.endpoints) == 0 {
			sa.ipNewEndpoints = nil
			continue
		}
		if minInterval > 0 && !sa.lastDrained.IsZero() {
			need := minInterval
			if !sa.hasNewStruct && steadyDrainInterval > need {
				need = steadyDrainInterval
			}
			if now.Sub(sa.lastDrained) < need {
				hasRemaining = true
				continue
			}
		}

		siteEst := len(sa.endpoints) * 240
		endpoints := make([]DeltaEndpoint, 0, len(sa.endpoints))
		for _, ep := range sa.endpoints {
			siteEst += (len(ep.queryParams) + len(ep.matrixParams)) * 96
			segs := make([]DeltaSegment, len(ep.segments))
			copy(segs, ep.segments)
			for idx, mpMap := range ep.matrixParams {
				if idx < 0 || idx >= len(segs) {
					continue
				}
				segs[idx].MatrixParams = exportParamAccs(mpMap)
			}
			endpoints = append(endpoints, DeltaEndpoint{
				Method:        ep.method,
				CanonicalPath: ep.canonicalPath,
				Segments:      segs,
				QueryParams:   exportParamAccs(ep.queryParams),
				Hits:          ep.hits,
				DistinctIPEst: linearCountingEstimate(ep.ipBits),
			})
		}
		if len(out) > 0 && estBytes+siteEst > MaxDrainBytes {
			hasRemaining = true
			continue
		}
		delta := SiteDelta{
			Host:        host,
			WindowStart: sa.windowStart,
			WindowEnd:   now,
			Endpoints:   endpoints,
		}
		if err := delta.Validate(); err == nil {
			out = append(out, delta)
			estBytes += siteEst
		}
		c.totalEndpoints -= len(sa.endpoints)
		if c.totalEndpoints < 0 {
			c.totalEndpoints = 0
		}
		sa.windowStart = now
		sa.lastDrained = now
		sa.hasNewStruct = false
		sa.windowObserved = 0
		sa.fastCache = [64]fastPathSlot{}
		sa.endpoints = map[string]*endpointAcc{}
		sa.ipNewEndpoints = nil
	}
	c.dirty.Store(hasRemaining)
	return out
}

func recordParamAcc(sa *siteAcc, epKey string, dst map[string]*paramAcc, obs ObservedParam, maxParams, sampleCap int, weight uint64) {
	k := string(obs.Location) + "\x00" + obs.Name
	acc := dst[k]
	if acc == nil {
		if len(dst) >= maxParams {
			return
		}
		paramSig := sampleHash(epKey, k)
		if _, known := sa.knownStruct[paramSig]; !known {
			if len(sa.knownStruct) < MaxKnownStructPerSite {
				sa.knownStruct[paramSig] = struct{}{}
			}
			sa.hasNewStruct = true
		}
		acc = &paramAcc{
			location:   obs.Location,
			name:       obs.Name,
			typeCounts: map[ParamType]uint64{},
			minLen:     len(obs.Value),
			maxLen:     len(obs.Value),
		}
		dst[k] = acc
	}
	acc.hits += weight
	acc.typeCounts[obs.Type] += weight
	vLen := len(obs.Value)
	if vLen < acc.minLen {
		acc.minLen = vLen
	}
	if vLen > acc.maxLen {
		acc.maxLen = vLen
	}
	if len(acc.samples) < sampleCap && obs.Value != "" {
		redacted := RedactSample(obs.Value, obs.Type)
		dup := false
		for _, existing := range acc.samples {
			if existing == redacted {
				dup = true
				break
			}
		}
		if !dup {
			acc.samples = append(acc.samples, redacted)
		}
	}
}

func exportParamAccs(src map[string]*paramAcc) []DeltaParam {
	if len(src) == 0 {
		return nil
	}
	out := make([]DeltaParam, 0, len(src))
	for _, acc := range src {
		counts := make(map[ParamType]uint64, len(acc.typeCounts))
		for k, v := range acc.typeCounts {
			counts[k] = v
		}
		out = append(out, DeltaParam{
			Location:   acc.location,
			Name:       acc.name,
			TypeCounts: counts,
			MinLen:     acc.minLen,
			MaxLen:     acc.maxLen,
			Samples:    append([]string(nil), acc.samples...),
			Hits:       acc.hits,
		})
	}
	return out
}

func normalizeMethodFast(method string) string {
	switch method {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return method
	case "get":
		return "GET"
	case "post":
		return "POST"
	case "":
		return "GET"
	default:
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			return "GET"
		}
		return m
	}
}

func isStaticAssetPath(rawPath string) bool {
	if q := strings.IndexByte(rawPath, '?'); q >= 0 {
		rawPath = rawPath[:q]
	}
	seg := rawPath
	if slash := strings.LastIndexByte(rawPath, '/'); slash >= 0 {
		seg = rawPath[slash+1:]
	}
	if seg == "" {
		return false
	}
	if strings.EqualFold(seg, "favicon.ico") || strings.EqualFold(seg, "robots.txt") {
		return true
	}
	dot := strings.LastIndexByte(seg, '.')
	if dot <= 0 || dot == len(seg)-1 || len(seg)-dot > 7 {
		return false
	}
	var buf [8]byte
	extLen := len(seg) - dot
	for i := 0; i < extLen; i++ {
		c := seg[dot+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	switch string(buf[:extLen]) {
	case ".js", ".mjs", ".css", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp4", ".webm", ".mp3", ".wav",
		".pdf", ".zip", ".gz", ".br":
		return true
	default:
		return false
	}
}

// Zero-allocation inline FNV-1a 64-bit hash for fast hot-path sampling/cardinality estimation.
func sampleHash(a, b string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(a); i++ {
		h ^= uint64(a[i])
		h *= prime64
	}
	h ^= 0xff
	h *= prime64
	for i := 0; i < len(b); i++ {
		h ^= uint64(b[i])
		h *= prime64
	}
	return h
}
