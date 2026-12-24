package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

// TargetedInductionFunc is invoked locally on Edge (zero Core RTT) when secvec identifies
// an autonomous AI agent probe or multi-CWE reconnaissance actor, enabling per-IP
// X-AI-Diagnostic canary token injection via gateway.Manager.ApplyTargetedHoneypot.
type TargetedInductionFunc func(clientIP, host, attackerRole string)

type secvecPendingReq struct {
	verdict          secvec.Prediction
	vec2x            secvec.PVec2x
	sq8              []byte
	incidentID       string
	rawReq           []byte
	hasTimeBlindPrim bool
	staticMasquerade bool
}

type secvecRuntime struct {
	cfg         p.SecVecPolicy
	modelSHA256 string
	svEngine    *secvec.Engine
	guard       *secvec.EdgeGuard

	http               secvecHTTPMonitor
	totalEvaluated     atomic.Uint64
	shortCircuitFast   atomic.Uint64
	benignSuppressed   atomic.Uint64
	lowCredSuppressed  atomic.Uint64
	fastSkippedParams  atomic.Uint64
	allowlistVetoed    atomic.Uint64
	oodAbstained       atomic.Uint64
	t2GrayZone         atomic.Uint64
	decompressedBodies atomic.Uint64
	bombTruncated      atomic.Uint64
	lastEmbedCount     atomic.Uint32
	inductionCount     atomic.Uint64
	shadowAgree        atomic.Uint64
	shadowFPFiltered   atomic.Uint64
	shadowNovel        atomic.Uint64
	digestsEmitted     atomic.Uint64
	idleFlushed        atomic.Uint64
}

func buildSecVecRuntime(cfg *p.SecVecPolicy) (*secvecRuntime, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	eff := *cfg
	if eff.Mode == "" {
		eff.Mode = p.SecVecModeObserve
	}
	svEng, err := secvec.NewDefaultEngine()
	if err != nil {
		return nil, fmt.Errorf("init secvec engine: %w", err)
	}
	modelHash := p.SecVecBuiltin
	var payloadModel *secvec.Model
	if len(eff.CustomPayloadModel) > 0 {
		m, err := secvec.DecodeModel(eff.CustomPayloadModel)
		if err != nil {
			return nil, fmt.Errorf("decode custom .svmodel: %w", err)
		}
		payloadModel = m
		sum := sha256.Sum256(eff.CustomPayloadModel)
		modelHash = hex.EncodeToString(sum[:12])
		// Replace both 128d Stage-2 and downgraded 64d Stage-1 in CascadeFunnel so Stage-1 short-circuits reflect hot-pushed weights.
		if svEng.PayloadChain != nil {
			var m64 *secvec.Model
			if m.InputDim == secvec.DimPVec2x {
				m64, _ = m.Downgrade(secvec.DimPVec)
			}
			for _, st := range svEng.PayloadChain.Stages {
				ms, ok := st.(*secvec.ModelStage)
				if !ok || ms.Model == nil {
					continue
				}
				if ms.Model.InputDim == m.InputDim {
					ms.Model = m
				} else if m64 != nil && ms.Model.InputDim == secvec.DimPVec {
					ms.Model = m64
				}
			}
		}
	} else {
		payloadModel, err = secvec.DefaultPayloadModel()
		if err != nil {
			return nil, err
		}
	}

	egCfg := secvec.DefaultEdgeGuardConfig()
	switch eff.Sensitivity {
	case "strict":
		egCfg.Profile = secvec.SensitivityStrict
	case "low_fp", "code_doc_safe":
		egCfg.Profile = secvec.SensitivityCodeAndDocSafe
	default:
		egCfg.Profile = secvec.SensitivityBalanced
	}
	if eff.FlagScoreThreshold > 0 {
		egCfg.FlagScoreThreshold = eff.FlagScoreThreshold
	}
	if eff.WindowSeconds > 0 {
		egCfg.WindowDuration = time.Duration(eff.WindowSeconds) * time.Second
	}
	// P3 Pure-Observer invariant: never quarantine IPs inside EdgeGuard so subsequent CWEs are always observed.
	egCfg.QuarantineTTL = time.Nanosecond
	if eff.ReportCooldownSeconds > 0 {
		egCfg.ReportCooldown = time.Duration(eff.ReportCooldownSeconds) * time.Second
	}
	if eff.MaxDeepBytesKB > 0 {
		egCfg.MaxDeepBytesPerIPWindow = int64(eff.MaxDeepBytesKB) << 10
	}
	if eff.MaxTotalBytesMB > 0 {
		egCfg.MaxTotalBytesPerIPWindow = int64(eff.MaxTotalBytesMB) << 20
	}
	guard := secvec.NewEdgeGuardWithModel(payloadModel, egCfg)

	return &secvecRuntime{
		cfg:         eff,
		modelSHA256: modelHash,
		svEngine:    svEng,
		guard:       guard,
	}, nil
}

func sq8BytesFrom2x(v secvec.PVec2x) []byte {
	q := v.QuantizeSQ8()
	out := make([]byte, len(q))
	for i := range q {
		out[i] = byte(q[i])
	}
	return out
}

func severityFromSecVec(sev uint8, tier string) string {
	if tier == secvec.TierCritical || sev >= 4 {
		return "critical"
	}
	if tier == secvec.TierHigh || sev == 3 {
		return "high"
	}
	if sev == 2 {
		return "medium"
	}
	return "low"
}

func isBenignRegexOrConfigClass(label string) bool {
	switch label {
	case secvec.ClassBenignRegexRule, secvec.ClassBenignConfigLog, secvec.ClassBenignCodeJS, secvec.ClassBenignMarkupDoc, secvec.ClassBenignCrawlerBot:
		return true
	default:
		return false
	}
}

func isBenignOrAbstainedLabel(label string) bool {
	return label == secvec.ClassBenignCrawlerBot || label == secvec.ClassUnknownUnclassified
}

func hasByteNewline(b []byte) bool {
	for _, c := range b {
		if c == '\n' || c == '\r' {
			return true
		}
	}
	return false
}

// unescapeJSONParamBytes restores raw JSON string escape sequences (\n, \r, \t, \", \\, \/, \uXXXX)
// left verbatim by DissectHTTP's readJSONString so AnalyzeDocument sees real multi-line structure.
func unescapeJSONParamBytes(s string) []byte {
	if !strings.ContainsRune(s, '\\') {
		return []byte(s)
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case '"', '\\', '/':
			out = append(out, s[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'u':
			if i+4 < len(s) {
				var r rune
				ok := true
				for k := 1; k <= 4; k++ {
					hc := s[i+k]
					r <<= 4
					switch {
					case hc >= '0' && hc <= '9':
						r |= rune(hc - '0')
					case hc >= 'a' && hc <= 'f':
						r |= rune(hc - 'a' + 10)
					case hc >= 'A' && hc <= 'F':
						r |= rune(hc - 'A' + 10)
					default:
						ok = false
					}
				}
				if ok {
					var ubuf [4]byte
					n := copy(ubuf[:], string(r))
					out = append(out, ubuf[:n]...)
					i += 4
					continue
				}
			}
			out = append(out, '\\', 'u')
		default:
			out = append(out, '\\', s[i])
		}
	}
	return out
}

// SetDigestSink wires Lane-1 real-time compact SQ8 digest reporting (e.g. outbox.Queue.RecordDigest).
func (e *Engine) SetDigestSink(sink func(p.Match)) {
	if e == nil {
		return
	}
	e.matchMu.Lock()
	e.digestSink = sink
	e.matchMu.Unlock()
}

// SetIdleEvidenceSink wires Lane-2 idle-window Top-10 forensic evidence reporting (e.g. outbox.Queue.RecordIdleEvidence).
func (e *Engine) SetIdleEvidenceSink(sink func([]p.Match)) {
	if e == nil {
		return
	}
	e.matchMu.Lock()
	e.idleEvidenceSink = sink
	e.matchMu.Unlock()
}

// SetTargetedInductionHook wires Edge-local per-IP honeypot surface activation (zero Core RTT).
func (e *Engine) SetTargetedInductionHook(fn TargetedInductionFunc) {
	if e == nil {
		return
	}
	e.targetedInductionHook.Store(&fn)
}

func (e *Engine) triggerTargetedInduction(ip, host, role string, rt *secvecRuntime) {
	if e == nil || ip == "" || rt == nil || !rt.cfg.EnableTargetedInduction {
		return
	}
	if fnPtr := e.targetedInductionHook.Load(); fnPtr != nil && *fnPtr != nil {
		rt.inductionCount.Add(1)
		(*fnPtr)(ip, host, role)
	}
}

func (e *Engine) emitSecVecDigest(event p.Match, blocked, observe bool, rt *secvecRuntime) {
	if rt != nil {
		rt.digestsEmitted.Add(1)
	}
	e.matchMu.Lock()
	// Also record in Engine ring buffer so Engine.Report() & UI see live matches
	e.matchRing[e.matchHead] = event
	e.matchHead = (e.matchHead + 1) % matchRingCapacity
	if e.matchCount < matchRingCapacity {
		e.matchCount++
	}
	dSink := e.digestSink
	mSink := e.sink
	e.matchMu.Unlock()

	if blocked {
		if observe {
			e.wouldBlock.Add(1)
		} else {
			e.blocked.Add(1)
		}
	}
	if dSink != nil {
		e.dispatchSink(dSink, event)
	} else if mSink != nil {
		// Fallback to main sink as compact metadata-only digest if dedicated digestSink wasn't wired
		compact := event
		compact.MetadataOnly = true
		compact.Evidence = nil
		compact.EvidenceID = ""
		e.dispatchSink(mSink, compact)
	}
}

func (e *Engine) flushTop10ToIdleOutbox(ip, incidentID string, rt *secvecRuntime) {
	if e == nil || e.top10Store == nil || ip == "" {
		return
	}
	topItems := e.top10Store.DrainTop10(ip, incidentID)
	if len(topItems) == 0 {
		return
	}
	if rt != nil {
		rt.idleFlushed.Add(uint64(len(topItems)))
	}
	e.matchMu.Lock()
	iSink := e.idleEvidenceSink
	e.matchMu.Unlock()
	if iSink != nil {
		defer func() {
			if recover() != nil {
				e.recoveredPanics.Add(1)
			}
		}()
		iSink(topItems)
	}
}

// checkSecVecQuarantineStage0 is intentionally a no-op for traffic blocking:
// SecVec never bans an IP. Standalone WAF decisions are per request only.
// Managed nodes always require a Core policy for any enforcement.
func (e *Engine) checkSecVecQuarantineStage0(w http.ResponseWriter, r *http.Request, ip, host string, observe bool, rt *secvecRuntime, now time.Time) bool {
	return false
}

// LastRequestEmbedCount returns the exact number of parameter vectors computed on the
// most recent request evaluated by SecVec (used by CI complexity gates to assert <= 16).
func (e *Engine) LastSecVecEmbedCount() int {
	if e == nil {
		return 0
	}
	snap := e.snapshot.Load()
	if snap == nil || snap.secvec == nil {
		return 0
	}
	return int(snap.secvec.lastEmbedCount.Load())
}

func hasExplicitTimeBlindPrimitive(s string) bool {
	if len(s) < 6 {
		return false
	}
	ls := strings.ToLower(s)
	return strings.Contains(ls, "sleep(") || strings.Contains(ls, "sleep (") ||
		strings.Contains(ls, "pg_sleep") || strings.Contains(ls, "waitfor ") ||
		strings.Contains(ls, "benchmark(") || strings.Contains(ls, "dbms_pipe.receive_message")
}

func hasDangerousNonHTTPScheme(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	for _, sc := range []string{"gopher://", "dict://", "file://", "ldap://", "ldaps://", "rmi://", "jndi:", "jar:", "phar://"} {
		if strings.Contains(ls, sc) {
			return true
		}
	}
	return false
}

func isDynamicResponseMasqueradingStatic(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode >= 500 {
		return true
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotModified {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "application/problem+json") ||
		strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "application/xml") ||
		strings.Contains(ct, "text/xml")
}

func buildStaticMasqueradeReqWire(r *http.Request, rc *RequestContext) []byte {
	if rc != nil && len(rc.ReqRawWire) > 0 {
		return sanitizeRawWireForSecVec(rc.ReqRawWire)
	}
	method := http.MethodGet
	uri := "/"
	host := ""
	if r != nil {
		if r.Method != "" {
			method = r.Method
		}
		if r.URL != nil && r.URL.RequestURI() != "" {
			uri = r.URL.RequestURI()
		}
		host = r.Host
	}
	if rc != nil {
		if rc.ReqSample.Method != "" {
			method = rc.ReqSample.Method
		}
		if rc.ReqSample.Path != "" {
			uri = rc.ReqSample.Path
		}
		if rc.Host != "" {
			host = rc.Host
		}
	}
	var b bytes.Buffer
	b.WriteString(method)
	b.WriteByte(' ')
	b.WriteString(uri)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(host)
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

// evaluateSecVecRequestStage2 runs the 4-zone yaklang/lowhttp dissector + Top-16 min-heap +
// 256B hotspot slicer + SecVec CascadeFunnel (64d -> 128d). On managed
// engines this stage is always observation-only.
func (e *Engine) evaluateSecVecRequestStage2(
	w http.ResponseWriter,
	r *http.Request,
	rc *RequestContext,
	sample p.Sample,
	rawWire, inspectionBody []byte,
	mp *firetpl.MultipartView,
	bodyTotalBytes int,
	bodyTruncated, excluded, underPressure, observe bool,
	redactMode string,
	evCfg p.EvidenceConfig,
	rt *secvecRuntime,
	now time.Time,
) (blocked bool, svHit bool, svBenignSuppressed bool) {
	if rt == nil || rt.guard == nil || rt.svEngine == nil || excluded {
		return false, false, false
	}
	rt.totalEvaluated.Add(1)
	if isProvablyCleanIdentifierRequest(r, sample, inspectionBody, bodyTruncated) {
		rt.lastEmbedCount.Store(0)
		return false, false, false
	}

	if mp == nil && rc != nil {
		mp = rc.Multipart
	}

	// 1. Run 4-Zone Purifier + Decoded Gate-1 Fast-Skip + 256B Hotspot Slicing + Top-16 Pre-Risk Min-Heap
	dissect := dissectHTTPRequestForSecVec(r, sample, inspectionBody, mp, bodyTruncated)
	if dissect.fastSkipped > 0 {
		rt.fastSkippedParams.Add(dissect.fastSkipped)
	}
	if dissect.decompressed {
		rt.decompressedBodies.Add(1)
	}
	if dissect.bombTruncated {
		rt.bombTruncated.Add(1)
	}
	if dissect.staticFastPath {
		rt.lastEmbedCount.Store(0)
		if rc != nil && rc.ExpectResponseHook {
			rc.StaticFastPath = true
		}
		return false, false, false
	}
	if dissect.benignDocSuppressed && len(dissect.candidates) == 0 {
		rt.lastEmbedCount.Store(0)
		rt.benignSuppressed.Add(1)
		return false, false, true
	}

	// The HTTP detector has no access to the writer or the enforcement branch.
	// Keep the existing fast paths and Core reporting threshold intact.
	inspected := false
	capture := p.CaptureComplete
	if bodyTruncated || dissect.bombTruncated {
		capture = p.CapturePartial
	} else if r.ProtoMajor > 1 || r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) > 0 || (r.ContentLength > 0 && r.ContentLength != int64(len(inspectionBody))) {
		capture = p.CaptureUnknown
	}
	if p.SecVecHTTPEnabled {
		defer func() {
			if !inspected {
				rt.http.observe(rawWire, capture, false, underPressure)
			}
		}()
	}
	mode := rt.cfg.EffectiveMode()

	// 2. Compute 40d HTTP context vector [88..127] from zero-body purified context header wire (0 payload embeds)
	ctxRep := rt.svEngine.AnalyzeHTTP(dissect.contextWire, nil, secvec.FlowMeta{})
	var httpCtx40 [40]float32
	copy(httpCtx40[:], ctxRep.Dissection.Vec2x[88:128])

	// 3. Embed & evaluate AT MOST K <= 16 purified candidate slots directly (zero re-serialization distortion)
	embedCount := len(dissect.candidates)
	rt.lastEmbedCount.Store(uint32(embedCount))

	type candidateParamHit struct {
		secvec.ParamHit
		fullValue string
		isHotspot bool
	}
	var paramHits []candidateParamHit
	var bestAtk, bestBenign secvec.Prediction
	hasAtk, hasBenign := false, false
	var pooled88 [88]float32
	hasPooled := false
	bestPoolRisk := float32(-1)
	var maxParamAtk float32
	var topCandPtr *dissectedCandidate
	anyTimeBlindPrim := false

	if rt.svEngine.PayloadChain != nil && embedCount > 0 {
		// Stack-allocated fixed buffer (<=16 slots) avoids an 8 KiB heap allocation per request.
		var candVecsBuf [MaxSecVecCandidateSlots]secvec.PVec2x
		candVecs := candVecsBuf[:embedCount]
		for i := range dissect.candidates {
			cand := &dissect.candidates[i]
			if hasExplicitTimeBlindPrimitive(cand.value) {
				anyTimeBlindPrim = true
			}
			p2 := secvec.EmbedPayload2xString(secvec.NumericSQLScoringView(cand.value))
			ownAtk := maxOwnAttackPrimitive(&p2)
			if ownAtk > maxParamAtk {
				maxParamAtk = ownAtk
			}
			// Run SpacePayload CascadeFunnel on pure [0..87] payload coordinates before stamping SpaceFlow [88..127] context.
			cv := rt.svEngine.PayloadChain.RunVec2x(p2)
			v := cv.Final
			if v.AllowlistVetoed {
				rt.allowlistVetoed.Add(1)
			}
			if v.IsOOD || v.Label == secvec.ClassUnknownUnclassified {
				rt.oodAbstained.Add(1)
			}

			copy(p2[88:128], httpCtx40[:])
			p2[secvec.Dim2xParamLocCode] = encodeSecVecParamLoc(cand.loc)
			p2[secvec.Dim2xHTTPMaxParamAtk] = ownAtk
			candVecs[i] = p2

			// Max-Margin Pooling across the <=16 candidates (including v0.2.5 crawler & config suppressors)
			var maxSupp float32
			if p2[secvec.DimPrimPromptInj] < 0.45 {
				for d := secvec.Dim2xSuppressProse; d <= secvec.Dim2xSuppressCleanStruct; d++ {
					if p2[d] > maxSupp {
						maxSupp = p2[d]
					}
				}
				if p2[secvec.DimCrawlerBotSignal] > maxSupp {
					maxSupp = p2[secvec.DimCrawlerBotSignal]
				}
				if p2[secvec.DimBenignConfigSysSignal] > maxSupp {
					maxSupp = p2[secvec.DimBenignConfigSysSignal]
				}
			}
			poolRisk := ownAtk*2.0 - maxSupp*0.75
			if !hasPooled || poolRisk > bestPoolRisk {
				bestPoolRisk = poolRisk
				copy(pooled88[:], p2[:88])
				hasPooled = true
			}
			if cand.loc == secvec.LocHeader &&
				(strings.EqualFold(cand.name, "referer") || strings.EqualFold(cand.name, "origin")) &&
				(v.Label == secvec.ClassSSRF || v.Label == secvec.ClassOpenRedirect) &&
				!containsCloudIMDSHost(strings.ToLower(cand.value)) &&
				!hasDangerousNonHTTPScheme(cand.value) {
				continue
			}
			if v.Label == secvec.ClassPathTraversal && cand.loc != secvec.LocPath && isPlainBasenameNoPathTraversal([]byte(cand.value)) {
				continue
			}
			if !v.IsAttack || isBenignOrAbstainedLabel(v.Label) {
				if !hasBenign || v.AttackProb > bestBenign.AttackProb {
					bestBenign = v
					hasBenign = true
				}
				continue
			}
			if v.Confidence >= 0.45 {
				fullVal := cand.fullValue
				if fullVal == "" {
					fullVal = cand.value
				}
				paramHits = append(paramHits, candidateParamHit{
					ParamHit: secvec.ParamHit{
						Location: cand.loc,
						Name:     cand.name,
						Value:    cand.value,
						Verdict:  v,
					},
					fullValue: fullVal,
					isHotspot: cand.isHotspot,
				})
				if !hasAtk || v.AlertCredibility() > bestAtk.AlertCredibility() {
					bestAtk = v
					hasAtk = true
					cCopy := *cand
					topCandPtr = &cCopy
				}
			}
		}
		for i := range candVecs {
			for d := 16; d < 40; d++ {
				if candVecs[i][d] > pooled88[d] {
					pooled88[d] = candVecs[i][d]
				}
			}
			if candVecs[i][secvec.DimReconScannerSignal] > pooled88[secvec.DimReconScannerSignal] {
				pooled88[secvec.DimReconScannerSignal] = candVecs[i][secvec.DimReconScannerSignal]
			}
			if candVecs[i][secvec.DimEvasionUnicodeSplit] > pooled88[secvec.DimEvasionUnicodeSplit] {
				pooled88[secvec.DimEvasionUnicodeSplit] = candVecs[i][secvec.DimEvasionUnicodeSplit]
			}
			for d := 64; d < 76; d++ {
				if candVecs[i][d] > pooled88[d] {
					pooled88[d] = candVecs[i][d]
				}
			}
			for d := secvec.Dim2xSubOpenRedirect; d <= secvec.Dim2xSubURLAuthorityRisk; d++ {
				if candVecs[i][d] > pooled88[d] {
					pooled88[d] = candVecs[i][d]
				}
			}
		}
	}

	// Sort paramHits by AlertCredibility descending
	for i := 1; i < len(paramHits); i++ {
		cur := paramHits[i]
		j := i - 1
		for j >= 0 && paramHits[j].Verdict.AlertCredibility() < cur.Verdict.AlertCredibility() {
			paramHits[j+1] = paramHits[j]
			j--
		}
		paramHits[j+1] = cur
	}

	var flowVec secvec.PVec2x
	copy(flowVec[:88], pooled88[:])
	copy(flowVec[88:128], httpCtx40[:])
	flowVec[secvec.Dim2xParamLocCode] = 0.0
	if maxParamAtk > flowVec[secvec.Dim2xHTTPMaxParamAtk] {
		flowVec[secvec.Dim2xHTTPMaxParamAtk] = maxParamAtk
	}

	verdict := ctxRep.TopPayload
	if hasAtk {
		verdict = bestAtk
	} else if hasBenign {
		verdict = bestBenign
	}

	// 4. Evaluate Top-4 parameter hits through EdgeGuard (document arbitration + per-IP sliding window)
	var dec secvec.EdgeDecision
	if len(paramHits) > 0 {
		limit := min(len(paramHits), 4)
		foundConfirmedAtk := false
		var lastBenignVerdict secvec.Prediction
		hasBenignOverride := false

		for i := 0; i < limit; i++ {
			hit := paramHits[i]
			targetBytes := []byte(hit.fullValue)
			if len(targetBytes) == 0 {
				targetBytes = []byte(hit.Value)
			}
			if len(targetBytes) == 0 {
				continue
			}
			if benignCls, ok := arbitrateAuthenticRuleOrConfigDoc(targetBytes); ok {
				meta := secvec.LookupClassMeta(benignCls)
				lastBenignVerdict = secvec.Prediction{
					Label:      benignCls,
					CNName:     meta.CNName,
					Meta:       meta,
					Confidence: 0.96,
					Tier:       secvec.TierBenign,
				}
				hasBenignOverride = true
				continue
			}
			d := rt.guard.InspectPayloadAt(sample.IP, targetBytes, now)
			if d.FastShortCircuit {
				dec = d
				verdict = hit.Verdict
				foundConfirmedAtk = true
				break
			}
			if d.Verdict.IsAttack || d.HighDensityBomb {
				dec = d
				verdict = hit.Verdict
				if d.Verdict.IsAttack && d.Verdict.AlertCredibility() > verdict.AlertCredibility() {
					verdict = d.Verdict
				}
				foundConfirmedAtk = true
				break
			}
			// If full document is NOT a technical code/config/regex/markup doc (e.g. WAF-A-MoLE plain prose stuffing),
			// and the 256B dense hotspot window triggered a high-credibility Stage-2 attack verdict, preserve the hit
			// without double-charging EdgeGuard's per-IP deep-byte budget.
			if hit.isHotspot && !isBenignRegexOrConfigClass(d.Verdict.Label) &&
				hit.Verdict.IsAttack && hit.Verdict.AlertCredibility() >= max(rt.cfg.EffectiveMinCredibility(), float32(0.82)) {
				dec = d
				verdict = hit.Verdict
				foundConfirmedAtk = true
				break
			}
			if isBenignRegexOrConfigClass(d.Verdict.Label) || len(targetBytes) >= 64 || hasByteNewline(targetBytes) {
				lastBenignVerdict = d.Verdict
				hasBenignOverride = true
				continue
			}
			dec = d
			verdict = hit.Verdict
			foundConfirmedAtk = true
			break
		}
		if !foundConfirmedAtk && hasBenignOverride {
			verdict = lastBenignVerdict
			rt.benignSuppressed.Add(1)
			return false, false, true
		}
	}

	if !verdict.IsAttack && (dissect.benignDocSuppressed || isBenignRegexOrConfigClass(verdict.Label) || isBenignRegexOrConfigClass(dec.Verdict.Label)) {
		rt.benignSuppressed.Add(1)
		return false, false, true
	}

	tier := verdict.TriageTier()
	if tier == secvec.TierReview {
		rt.t2GrayZone.Add(1)
	}
	role := ctxRep.Attacker.Role
	reqVerdict := ctxRep.RequestVerdict
	if rt.svEngine.RequestModel != nil && hasPooled {
		reqVerdict = rt.svEngine.RequestModel.Predict2x(flowVec)
	}
	isDebugProbe := reqVerdict.Label == secvec.ReqDebugMetadata && reqVerdict.Confidence >= 0.60
	isStealthAgent := role == secvec.RoleStealthAIAgent

	if tier == secvec.TierBenign && !dec.Flagged && !dec.HighDensityBomb && !isStealthAgent && !isDebugProbe {
		return false, false, false
	}

	sq8 := sq8BytesFrom2x(flowVec)
	incidentID := fmt.Sprintf("sv-%s-%d", sample.IP, now.Unix()/60)

	// Attach pending request state BEFORE credibility threshold filtering so Stage-3 response
	// hard content-leak confirmation (BypassThresholdOnConfirmed) can still catch real leaks.
	if rc != nil && rc.ExpectResponseHook && (verdict.IsAttack || isDebugProbe) {
		rc.secvecPending = &secvecPendingReq{
			verdict:          verdict,
			vec2x:            flowVec,
			sq8:              sq8,
			incidentID:       incidentID,
			rawReq:           buildStage3PendingReqWire(dissect.contextWire, topCandPtr),
			hasTimeBlindPrim: anyTimeBlindPrim,
		}
	}

	if mode == p.SecVecModeShadowDiff {
		isAttackHit := tier == secvec.TierHigh || tier == secvec.TierCritical || dec.Flagged || dec.HighDensityBomb
		return false, isAttackHit, false
	}

	// Non-intrusive targeted honeypot induction on suspicious AI Agent / recon probes
	// Never induce verified benign search/AI/monitoring crawlers (ClassBenignCrawlerBot).
	isCrawlerBot := verdict.Label == secvec.ClassBenignCrawlerBot || dec.Verdict.Label == secvec.ClassBenignCrawlerBot
	isReconProbe := verdict.Label == secvec.ClassReconScanner && verdict.AlertCredibility() >= 0.60
	if !isCrawlerBot && (isStealthAgent || isDebugProbe || isReconProbe || (verdict.IsAttack && tier == secvec.TierReview)) {
		e.triggerTargetedInduction(sample.IP, sample.Host, role, rt)
	}

	if (!verdict.IsAttack || isBenignOrAbstainedLabel(verdict.Label)) && !dec.HighDensityBomb {
		return false, false, false
	}

	// Enforce T4 / T3 / T2 & Custom Percentage Credibility Threshold (EffectiveMinCredibility).
	// Under standard default/T3 policies (minCred <= 0.85), allow white-box multi-primitive confirmed
	// wrapper-smuggling exploits (AttackProb >= 0.95, MultiPrimConfirm >= 0.75, cred >= 0.70) through.
	cred := verdict.AlertCredibility()
	minCred := rt.cfg.ReportingThreshold(e.id, sample.Host, now)
	confirmedMultiPrim := minCred <= 0.85 && verdict.IsAttack && verdict.AttackProb >= 0.95 && cred >= 0.70 && flowVec[secvec.Dim2xMultiPrimConfirm] >= 0.75
	if !dec.HighDensityBomb && !confirmedMultiPrim && cred < minCred {
		rt.lowCredSuppressed.Add(1)
		return false, false, false
	}

	loggedPath := sample.Path
	if idx := strings.IndexByte(loggedPath, '?'); idx >= 0 {
		loggedPath = loggedPath[:idx]
	}
	if len(loggedPath) > 512 {
		loggedPath = loggedPath[:512]
	}
	logged := p.Sample{IP: sample.IP, Host: sample.Host, Path: loggedPath, Method: sample.Method}
	sevStr := severityFromSecVec(verdict.Meta.Severity, tier)
	ruleID := "secvec-" + strings.ToLower(verdict.Label)
	if verdict.Label == "" {
		ruleID = "secvec-edgeguard"
	}
	reason := pureSecVecReason(verdict.CNName, dec.HighDensityBomb, false)
	matchedLoc := ""
	matchedSnippet := ""
	if len(paramHits) > 0 {
		matchedLoc = formatSecVecParamLocation(string(paramHits[0].Location), paramHits[0].Name)
		matchedSnippet = p.RedactTextSnippet(paramHits[0].Value, paramHits[0].Name, redactMode, 160)
	}
	summaryCN := ""
	if dec.ReasonCN != "" && (dec.HighDensityBomb || dec.Flagged) {
		summaryCN = p.NormalizeSecVecText(dec.ReasonCN)
	}

	inspected = true
	svMeta := &p.SecVecVerdictMeta{
		HTTP:             rt.http.observe(rawWire, capture, true, underPressure),
		Source:           "edge_secvec",
		CWE:              verdict.CWE,
		AttackID:         verdict.AttackID,
		AttackTactic:     verdict.AttackTactic,
		ClassLabel:       verdict.Label,
		ClassCN:          verdict.CNName,
		Confidence:       verdict.Confidence,
		Credibility:      verdict.AlertCredibility(),
		TriageTier:       tier,
		AttackerRole:     role,
		WindowScore:      dec.WindowScore,
		WindowAttackHits: dec.WindowAttackHits,
		DistinctCWEs:     dec.DistinctCWEs,
		HighDensityBomb:  dec.HighDensityBomb,
		MatchedLocation:  matchedLoc,
		MatchedSnippet:   matchedSnippet,
		SummaryCN:        summaryCN,
		VecSQ8:           sq8,
		IncidentID:       incidentID,
	}

	// Only the standalone WAF may act on a calibrated attack. Neither a
	// reporting exception, a review nor an HTTP shadow verdict can block.
	decision, wouldDecision, modeStr := "observe", "", "observe"
	localHit := e.localSecVecMode(mode) &&
		verdict.IsAttack && !verdict.AllowlistVetoed && (tier == secvec.TierHigh || tier == secvec.TierCritical) &&
		cred >= rt.cfg.EffectiveMinCredibility()
	// Keep telemetry and the original evidence. An isolated product name
	// or display label can only explain its own complete candidate.
	if localHit && len(paramHits) == 1 && !anyTimeBlindPrim && !dec.HighDensityBomb && !isDebugProbe &&
		!bodyTruncated && !dissect.bombTruncated && !dissect.contentTypeSpoofed && !dissect.hasHPP &&
		!dissect.hasDuplicateJSONKeys && dissect.totalExtracted <= MaxSecVecCandidateSlots {
		hit := &paramHits[0]
		if !hit.isHotspot && hit.fullValue == hit.Value && hit.Verdict.Label == verdict.Label {
			switch {
			case hit.Location == secvec.LocHeader && hit.Name == "user-agent" && verdict.Label == secvec.ClassReconScanner && scannerProduct(hit.Value):
				localHit = false
				reason = "独立客户端产品标识，仅记录"
			case !dissect.decompressed && localTextEvidence(r, inspectionBody, hit.ParamHit, rt.cfg.LocalTextFields):
				localHit = false
				reason = "完整说明文字或已声明的纯文本样例，仅记录"
			}
		}
	}
	if localHit {
		if !observe && rc != nil && rc.ProtectionMode == "enforce" {
			decision, modeStr, blocked = "block", "enforce", true
		} else {
			wouldDecision = "block"
		}
	}

	// Allocate one unified match UUID so Lane-1 real-time digest and Lane-2 idle evidence
	// map to the exact same protection_matches row on Core without double-counting alerts.
	matchID := uuid.NewString()

	// Cache pre-redacted forensic sample in Per-IP Top-10 Evidence Heap (for idle-window upload when triggered)
	if !underPressure && !evCfg.Disabled && e.top10Store != nil && verdict.IsAttack {
		forensics := p.EvidenceMatchForensics{
			Engine:        "secvec",
			RuleID:        ruleID,
			Revision:      1,
			Phase:         "request",
			Decision:      decision,
			WouldDecision: wouldDecision,
		}
		if len(paramHits) > 0 {
			topHit := paramHits[0]
			snip := topHit.Value
			if len(snip) > 256 {
				snip = snip[:256]
			}
			forensics.MatchedClauses = []p.EvidenceMatchedClause{{
				Channel: "request",
				Name:    topHit.Name,
				Type:    "secvec",
				Part:    string(topHit.Location),
				Pattern: topHit.Verdict.CWE + ":" + topHit.Verdict.Label,
				Snippet: snip,
			}}
		}
		ev := BuildRequestEvidence(evCfg, rc, r, sample, rawWire, inspectionBody, bodyTotalBytes, bodyTruncated, forensics)
		if ev != nil {
			ev.TraceID = matchID
			blob := finalizeEvidenceBlob(ev, redactMode)
			if len(blob) > 0 {
				evMatch := p.Match{
					RequestAtMs:   requestStartedMs(rc),
					MetadataOnly:  false,
					Mode:          modeStr,
					WouldDecision: wouldDecision,
					Evidence:      blob,
					EvidenceID:    matchID,
					SecVec:        svMeta,
					ID:            matchID,
					RuleID:        ruleID,
					Revision:      1,
					EdgeID:        e.id,
					At:            now,
					Sample:        logged,
					Decision:      decision,
					Engine:        "secvec",
					Severity:      sevStr,
					StrategyLabel: tier,
					Reason:        reason,
					Diagnostics:   p.Diagnostics{Level: "request"},
				}
				score := cred*float32(max(1, int(verdict.Meta.Severity))) + 0.1*dec.WindowScore
				e.top10Store.Push(sample.IP, score, evMatch, now)
			}
		}
	}

	// Emit real-time Lane-1 observation digest whenever credibility meets or exceeds EffectiveMinCredibility (T4/T3/T2/custom %)
	// or confirmedMultiPrim caught a wrapper-smuggled exploit under standard T3 policies.
	shouldEmitDigest := cred >= minCred || confirmedMultiPrim || dec.HighDensityBomb || dec.ShouldReport
	if shouldEmitDigest {
		digestMeta := *svMeta
		digestMeta.DigestOnly = true
		digestMeta.SummaryCN = ""
		digestMatch := p.Match{
			RequestAtMs:   requestStartedMs(rc),
			MetadataOnly:  true,
			Mode:          modeStr,
			WouldDecision: wouldDecision,
			SecVec:        &digestMeta,
			ID:            matchID,
			RuleID:        ruleID,
			Revision:      1,
			EdgeID:        e.id,
			At:            now,
			Sample:        logged,
			Decision:      decision,
			Engine:        "secvec",
			Severity:      sevStr,
			StrategyLabel: tier,
			Reason:        reason,
			Diagnostics:   p.Diagnostics{Level: "summary"},
		}
		if !evCfg.Disabled && !underPressure && len(rawWire) != 0 {
			e.localPacket(matchID, rawWire, capture)
		}
		e.emitSecVecDigest(digestMatch, localHit, !blocked, rt)
		if localHit {
			if marker, ok := w.(interface{ FirebreakDecision(string, string) }); ok {
				marker.FirebreakDecision(ruleID, matchID)
			}
		}
		if blocked {
			rc.ReportedBlocked.Store(true)
			if marker, ok := w.(interface{ FirebreakReportedBlock() }); ok {
				marker.FirebreakReportedBlock()
			}
		}
		if rc != nil {
			rc.SecVecHit.Store(true)
		}
		if marker, ok := w.(interface{ FirebreakSecVecHit() }); ok {
			marker.FirebreakSecVecHit()
		}
		if (tier != secvec.TierBenign && tier != secvec.TierLowNoise) || dec.HighDensityBomb {
			if rc != nil {
				rc.Matched.Store(true)
				rc.ReportedHit.Store(true)
			}
			if marker, ok := w.(interface{ FirebreakReportedHit() }); ok {
				marker.FirebreakReportedHit()
			} else if marker, ok := w.(interface{ FirebreakMatched() }); ok {
				marker.FirebreakMatched()
			}
		}
		if dec.ShouldReport || dec.Flagged || cred >= minCred || confirmedMultiPrim || dec.HighDensityBomb {
			e.flushTop10ToIdleOutbox(sample.IP, incidentID, rt)
		}
	}

	return blocked, shouldEmitDigest, false
}

// evaluateSecVecResponseStage3 performs non-blocking bidirectional HTTP request+response
// exploit confirmation and emits critical telemetry digests to Core without modifying responses.
// Pure slow latency (>=4.5s) NEVER triggers confirmation on normal LLM/report APIs unless the
// request explicitly carried a time-blind delay primitive meeting EffectiveMinCredibility.
func (e *Engine) evaluateSecVecResponseStage3(
	resp *http.Response,
	rc *RequestContext,
	respBodyBytes []byte,
	latencyMS int,
	observe bool,
	rt *secvecRuntime,
	now time.Time,
) bool {
	if rt == nil || rt.svEngine == nil || resp == nil || rc == nil || rc.secvecPending == nil {
		return false
	}
	pend := rc.secvecPending
	minCred := rt.cfg.ReportingThreshold(e.id, rc.Host, now)
	allowTimeBlind := pend.hasTimeBlindPrim && pend.verdict.Label == secvec.ClassSQLi && pend.verdict.AlertCredibility() >= minCred

	if !pend.verdict.IsAttack && !pend.staticMasquerade && resp.StatusCode < 500 && !allowTimeBlind {
		return false
	}
	mode := rt.cfg.EffectiveMode()
	if mode == p.SecVecModeShadowDiff {
		return false
	}

	flowMeta := secvec.FlowMeta{}
	if allowTimeBlind {
		flowMeta.LatencyMs = float64(latencyMS)
	}
	respWireBuf := buildRespWireScanBufPooled(resp, respBodyBytes)
	rep := rt.svEngine.AnalyzeHTTP(pend.rawReq, respWireBuf.Bytes(), flowMeta)
	releaseWireScanBuf(respWireBuf)

	hasHardContentLeak := len(respBodyBytes) > 0 && (rep.Attacker.ExploitSuccess ||
		(rep.TrafficVerdict.Label == secvec.TfcExploitSucceeded && rep.TrafficVerdict.Confidence >= 0.52) ||
		(pend.staticMasquerade && rep.ResponseVerdict.IsAttack && rep.ResponseVerdict.AlertCredibility() >= 0.85))
	timeBlindConfirmed := allowTimeBlind && latencyMS >= 4500

	if hasHardContentLeak {
		if pend.staticMasquerade && pend.verdict.Label == "" {
			switch {
			case rep.TopPayload.IsAttack && rep.TopPayload.Label != "":
				pend.verdict = rep.TopPayload
			case rep.ResponseVerdict.Label != "":
				pend.verdict = rep.ResponseVerdict
			default:
				pend.verdict = rep.TrafficVerdict
			}
		}
		if !rt.cfg.ShouldBypassOnConfirmed() && pend.verdict.AlertCredibility() < minCred {
			rt.lowCredSuppressed.Add(1)
			return false
		}
	} else if !timeBlindConfirmed {
		return false
	}

	sq8 := sq8BytesFrom2x(rep.Dissection.Vec2x)
	loggedPath := rc.ReqSample.Path
	if idx := strings.IndexByte(loggedPath, '?'); idx >= 0 {
		loggedPath = loggedPath[:idx]
	}
	if len(loggedPath) > 512 {
		loggedPath = loggedPath[:512]
	}
	decision := "observe"
	wouldDecision := ""
	modeStr := "observe"

	svMeta := &p.SecVecVerdictMeta{
		Source:           "edge_secvec",
		CWE:              pend.verdict.CWE,
		AttackID:         pend.verdict.AttackID,
		AttackTactic:     pend.verdict.AttackTactic,
		ClassLabel:       pend.verdict.Label,
		ClassCN:          pend.verdict.CNName,
		Confidence:       max(pend.verdict.Confidence, rep.TrafficVerdict.Confidence),
		Credibility:      max(pend.verdict.AlertCredibility(), 0.92),
		TriageTier:       secvec.TierCritical,
		AttackerRole:     rep.Attacker.Role,
		ExploitSucceeded: true,
		SummaryCN:        p.NormalizeSecVecText(rep.Attacker.SummaryCN),
		VecSQ8:           sq8,
		IncidentID:       pend.incidentID,
		DigestOnly:       true,
	}
	digestMatch := p.Match{
		RequestAtMs:   requestStartedMs(rc),
		MetadataOnly:  true,
		Mode:          modeStr,
		WouldDecision: wouldDecision,
		SecVec:        svMeta,
		ID:            uuid.NewString(),
		RuleID:        "secvec-confirmed-" + strings.ToLower(pend.verdict.Label),
		Revision:      1,
		EdgeID:        e.id,
		At:            now,
		Sample:        p.Sample{IP: rc.ClientIP, Host: rc.Host, Path: loggedPath, Method: rc.ReqSample.Method},
		Decision:      decision,
		Engine:        "secvec",
		Severity:      "critical",
		StrategyLabel: "exploit_confirmed",
		Reason:        pureSecVecReason(pend.verdict.CNName, false, true),
		Diagnostics:   p.Diagnostics{Level: "summary"},
	}
	e.emitSecVecDigest(digestMatch, false, true, rt)
	if rc != nil {
		rc.SecVecHit.Store(true)
		rc.Matched.Store(true)
		rc.ReportedHit.Store(true)
	}
	e.flushTop10ToIdleOutbox(rc.ClientIP, pend.incidentID, rt)
	return false
}

func sanitizeRawWireForSecVec(rawWire []byte) []byte {
	if len(rawWire) == 0 {
		return rawWire
	}
	lineSep := []byte("\r\n")
	headEnd := bytes.Index(rawWire, []byte("\r\n\r\n"))
	if headEnd < 0 {
		headEnd = bytes.Index(rawWire, []byte("\n\n"))
		if headEnd >= 0 || !bytes.Contains(rawWire, []byte("\r\n")) {
			lineSep = []byte("\n")
		}
	}
	var head, tail []byte
	if headEnd >= 0 {
		head = rawWire[:headEnd]
		tail = rawWire[headEnd:]
	} else {
		head = rawWire
	}
	lines := bytes.Split(head, []byte("\n"))
	if len(lines) <= 1 {
		return rawWire
	}
	var kept [][]byte
	dropped := false
	for i, rawLine := range lines {
		line := bytes.TrimSuffix(rawLine, []byte("\r"))
		if i > 0 {
			if colon := bytes.IndexByte(line, ':'); colon > 0 {
				kLower := strings.ToLower(strings.TrimSpace(string(line[:colon])))
				val := strings.TrimSpace(string(line[colon+1:]))
				if shouldStripBenignSecVecHeader(kLower, val) {
					if !dropped {
						kept = make([][]byte, 0, len(lines)-1)
						for j := 0; j < i; j++ {
							kept = append(kept, bytes.TrimSuffix(lines[j], []byte("\r")))
						}
						dropped = true
					}
					continue
				}
			}
		}
		if dropped {
			kept = append(kept, line)
		}
	}
	if !dropped {
		return rawWire
	}
	var out bytes.Buffer
	out.Grow(len(rawWire))
	for i, line := range kept {
		if i > 0 {
			out.Write(lineSep)
		}
		out.Write(line)
	}
	if len(tail) > 0 {
		out.Write(tail)
	}
	return out.Bytes()
}

func shouldStripBenignSecVecHeader(kLower, val string) bool {
	switch kLower {
	case "referer", "origin":
		return isBenignNavURLHeader(val)
	case "x-forwarded-for", "x-real-ip", "x-client-ip", "true-client-ip",
		"cf-connecting-ip", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
		"x-scheme", "x-request-id", "x-correlation-id", "x-trace-id":
		return isBenignProxyHeader(val)
	case "if-none-match", "if-modified-since", "if-match", "if-unmodified-since",
		"range", "purpose", "sec-purpose", "save-data":
		return isBenignConditionalHeader(val)
	default:
		if strings.HasPrefix(kLower, "x-firebreak-") {
			return isBenignProxyHeader(val)
		}
		return false
	}
}

func containsCloudIMDSHost(lower string) bool {
	return strings.Contains(lower, "169.254.169.254") ||
		strings.Contains(lower, "100.100.100.200") ||
		strings.Contains(lower, "169.254.170.2") ||
		strings.Contains(lower, "metadata.google.internal") ||
		strings.Contains(lower, "metadata.azure.com")
}

// isBenignNavURLHeader reports whether a Referer/Origin header value is a standard
// http(s) navigation URL (including RFC-1918 intranet IPs like http://10.24.10.96/)
// with zero injection metacharacters, zero path-traversal sequences, and zero cloud IMDS hosts.
func isBenignNavURLHeader(val string) bool {
	if val == "" || len(val) > 1024 {
		return false
	}
	lower := strings.ToLower(val)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	if containsCloudIMDSHost(lower) || strings.Contains(lower, "../") || strings.Contains(lower, "..\\") || strings.Contains(lower, "%2e%2e") || strings.Contains(lower, "${") || strings.Contains(lower, "{{") {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '<', '>', '\'', '"', '`', '|', ';', '\\', '{', '}', '(', ')':
			return false
		}
	}
	return true
}

func isBenignProxyHeader(val string) bool {
	if val == "" || len(val) > 256 {
		return false
	}
	lower := strings.ToLower(val)
	if containsCloudIMDSHost(lower) {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == ':' || c == ',' || c == ' ' || c == '\t' || c == '-' || c == '_' || c == '[' || c == ']'
		if !ok {
			return false
		}
	}
	return true
}

func isBenignConditionalHeader(val string) bool {
	if val == "" || len(val) > 256 {
		return false
	}
	if strings.Contains(val, "..") || strings.Contains(val, "${") || strings.Contains(val, "{{") {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c < 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '<', '>', '\'', '`', '|', ';', '\\', '{', '}', '%', '$':
			return false
		}
	}
	return true
}

func pureSecVecReason(cnName string, highDensityBomb, exploitConfirmed bool) string {
	title := strings.TrimSpace(p.NormalizeSecVecText(cnName))
	if title == "" {
		if highDensityBomb {
			title = "高密度载荷冲击"
		} else {
			title = "语义向量告警"
		}
	}
	if exploitConfirmed && !strings.HasSuffix(title, "（回显实锤）") {
		title += "（回显实锤）"
	}
	return title
}

func formatSecVecParamLocation(loc, name string) string {
	l := strings.ToLower(strings.TrimSpace(loc))
	n := strings.TrimSpace(name)
	switch {
	case strings.Contains(l, "query"):
		if n != "" {
			return "Query 参数 · " + n
		}
		return "Query 参数"
	case strings.Contains(l, "body") || strings.Contains(l, "json") || strings.Contains(l, "form") || strings.Contains(l, "xml") || strings.Contains(l, "multipart"):
		if n != "" {
			return "Body 参数 · " + n
		}
		return "请求体 Body"
	case strings.Contains(l, "header"):
		if n != "" {
			return "Header · " + n
		}
		return "请求头 Header"
	case strings.Contains(l, "cookie"):
		if n != "" {
			return "Cookie · " + n
		}
		return "Cookie"
	case strings.Contains(l, "path") || strings.Contains(l, "uri"):
		return "URI 路径"
	default:
		if n != "" && l != "" {
			return loc + " · " + n
		}
		if n != "" {
			return n
		}
		return loc
	}
}
