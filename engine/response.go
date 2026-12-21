package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/blockpage"
	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
)

// InspectResponse executes response-stage prefiltering and evaluation in ModifyResponse:
// 1. Evaluates Dual (Request+Response) rules whose request side matched (Request AND Response).
// 2. Evaluates Response-Only rules (DLP redaction, PEM leaks, stacktrace suppression, 404 scans).
// 3. Performs sanitize (in-place body redaction + header strip) or block/ban_ip replacement.
// 4. Backfills origin HTTP responses onto pending observe/alert request-stage forensic bundles.
func (e *Engine) InspectResponse(resp *http.Response, observe bool) error {
	if e == nil || resp == nil || resp.Request == nil {
		return nil
	}
	snap := e.snapshot.Load()
	rc := RequestContextFrom(resp.Request.Context())
	if (rc != nil && (rc.Whitelisted || rc.BodyExcluded)) || e.excepted(resp.Request) {
		return nil
	}
	hasPendingBackfill := false
	hasPendingDual := false
	hasSecVecPending := false
	if rc != nil {
		rc.mu.Lock()
		hasPendingBackfill = len(rc.PendingBackfill) > 0
		rc.mu.Unlock()
		hasPendingDual = len(rc.PendingDual) > 0
		hasSecVecPending = rc.secvecPending != nil
	}

	var svRt *secvecRuntime
	if snap != nil {
		svRt = snap.secvec
	}
	// Zone 0 Anti-Static-Masquerade Backcheck: if a pure static extension (.css/.js/.png) bypassed
	// request-stage SecVec embedding, verify whether the origin actually returned dynamic JSON/HTML/5xx.
	if rc != nil && rc.StaticFastPath && !hasSecVecPending && svRt != nil && isDynamicResponseMasqueradingStatic(resp) {
		rc.secvecPending = &secvecPendingReq{
			incidentID:       fmt.Sprintf("sv-%s-%d", rc.ClientIP, time.Now().Unix()/60),
			rawReq:           buildStaticMasqueradeReqWire(resp.Request, rc),
			staticMasquerade: true,
		}
		hasSecVecPending = true
	}
	needsSecVecResp := hasSecVecPending && svRt != nil && (rc.secvecPending.verdict.IsAttack || rc.secvecPending.staticMasquerade || resp.StatusCode >= 500)
	hasActiveResp := snap != nil && snap.prefilter != nil && snap.prefilter.RespAcceptsStatus(resp.StatusCode, hasPendingDual)
	if !hasActiveResp && !hasPendingBackfill && !needsSecVecResp {
		// Check time-blind SQLi latency before early return if secvecPending is present
		if hasSecVecPending && svRt != nil && !rc.StartedAt.IsZero() && time.Since(rc.StartedAt) >= 4500*time.Millisecond {
			needsSecVecResp = true
		} else {
			return nil
		}
	}

	now := time.Now().UTC()
	latencyMS := 0
	if rc != nil && !rc.StartedAt.IsZero() {
		latencyMS = int(now.Sub(rc.StartedAt).Milliseconds())
	}

	skipBody, ct := firetpl.ShouldSkipResponseBody(resp, nil)
	var peek firetpl.PeekResult
	var respBodyBytes []byte
	if !skipBody && resp.Body != nil && resp.Body != http.NoBody {
		maxPeek := firetpl.DefaultResponseMaxBody
		if snap != nil && snap.maxRespPeek > maxPeek {
			maxPeek = snap.maxRespPeek
		}
		var err error
		peek, err = firetpl.PeekResponseBody(resp, maxPeek)
		if err == nil {
			respBodyBytes = peek.Decoded
			if len(respBodyBytes) == 0 {
				respBodyBytes = peek.WirePeek
			}
		}
	}

	redactMode := "mask"
	var evCfg p.EvidenceConfig
	if snap != nil {
		evCfg = snap.policy.Evidence
		if evCfg.RedactMode != "" {
			redactMode = evCfg.RedactMode
		}
	}

	// Backfill origin response onto any pending request-stage observe/alert evidence first.
	if rc != nil {
		rc.mu.Lock()
		pending := rc.PendingBackfill
		rc.PendingBackfill = nil
		rc.flushed = true
		rc.mu.Unlock()
		for _, item := range pending {
			if item.Evidence != nil {
				AttachResponseToEvidence(
					item.Evidence, evCfg, resp, respBodyBytes,
					len(peek.WirePeek), peek.Streamed, latencyMS, false, resp.StatusCode,
				)
				item.Match.Evidence = finalizeEvidenceBlob(item.Evidence, redactMode)
				if len(item.Match.Evidence) > 0 {
					item.Match.EvidenceID = item.Match.ID
				}
			}
			e.recordEvent(item.Match, item.Blocked, item.Observe)
		}
	}

	// Stage 3: secvec bidirectional HTTP request+response exploit confirmation
	if hasSecVecPending && svRt != nil {
		if e.evaluateSecVecResponseStage3(resp, rc, respBodyBytes, latencyMS, observe, svRt, now) {
			return nil
		}
	}

	if !hasActiveResp || snap == nil {
		return nil
	}

	respWireBuf := buildRespWireScanBufPooled(resp, respBodyBytes)
	respWire := respWireBuf.Bytes()
	candIndices, respFastHits := snap.prefilter.Resp.Scan(respWire, nil)
	if len(candIndices) == 0 {
		releaseWireScanBuf(respWireBuf)
		return nil
	}
	defer releaseWireScanBuf(respWireBuf)

	candSet := make(map[int]bool, len(candIndices))
	for _, idx := range candIndices {
		candSet[idx] = true
	}

	dualPendingByIdx := make(map[int]PendingDualRule)
	if rc != nil {
		for _, pd := range rc.PendingDual {
			dualPendingByIdx[pd.RuleIndex] = pd
		}
	}

	respIn := &firetpl.ResponseInput{
		StatusCode:  resp.StatusCode,
		LatencyMS:   latencyMS,
		ContentType: ct,
		HeaderBlock: buildHeaderBlockString(resp.Header),
		Headers:     resp.Header,
		Body:        string(respBodyBytes),
		Raw:         string(respWire),
	}

	reqSample := p.Sample{
		IP:     resp.Request.Header.Get("X-Firebreak-Real-IP"),
		Host:   resp.Request.Host,
		Path:   resp.Request.URL.EscapedPath(),
		Method: resp.Request.Method,
	}
	if rc != nil && rc.ReqSample.Method != "" {
		reqSample = rc.ReqSample
	}
	logged := p.Sample{IP: reqSample.IP, Host: reqSample.Host, Path: reqSample.Path, Method: reqSample.Method}
	if len(logged.Path) > 512 {
		logged.Path = logged.Path[:512]
	}

	nowNano := now.UnixNano()
	for idx, item := range snap.compiled {
		if item.firetpl == nil || !candSet[idx] {
			continue
		}
		v := item.version
		d := v.Definition
		if v.ExpiresAt != nil && !v.ExpiresAt.After(now) {
			continue
		}
		var pd *PendingDualRule
		switch item.channelMode {
		case firetpl.ChannelDual:
			got, ok := dualPendingByIdx[idx]
			if !ok {
				// Strict AND: if request half did not match, response half MUST NOT fire!
				continue
			}
			pd = &got
		case firetpl.ChannelResponseOnly:
		default:
			continue
		}

		allowed, isProbe := true, false
		if item.breaker != nil {
			allowed, isProbe = item.breaker.allow(nowNano)
			if !allowed {
				continue
			}
		}

		var reqVars map[string]string
		if pd != nil {
			reqVars = pd.ExtractedVars
		}
		evalRes, evalErr := item.firetpl.EvalResponse(respIn, reqVars)
		if evalErr != nil {
			e.recordItemFault(item, nowNano, isProbe, false, evalErr)
			continue
		}
		if item.breaker != nil {
			item.breaker.recordSuccess(isProbe)
		}
		if !evalRes.Matched {
			continue
		}

		tpl := item.firetpl.Template
		effObserve := observe || tpl.Mitigation.Mode == "observe" || d.Action == "observe"
		decision := d.Action
		if decision == "" {
			decision = tpl.Mitigation.Action
		}
		strategyLabel := decision
		var freqSnap *p.EvidenceFrequencySnapshot
		shouldEnforceAction := true

		if tpl.Frequency != nil && tpl.Frequency.Enabled && tpl.Frequency.Stage == "response" {
			if v.ID == "fb-freq-404-dir-scan" && resp.StatusCode == http.StatusNotFound && isBenignBrowser404AssetPath(reqSample.Path) {
				continue
			}
			freqDecision, fs, _ := e.evalFireTplFrequency(
				tpl.Frequency, tpl.Mitigation, effObserve,
				reqSample.Host, v.ID, v.Revision, reqSample.IP, reqSample.Path,
				resp.Request.Header, evalRes.ExtractedVars, now,
			)
			freqSnap = fs
			if freqDecision == "pass" || freqDecision == "alert" {
				shouldEnforceAction = false
				if freqDecision == "pass" {
					continue
				}
				decision = "alert"
			} else {
				decision = freqDecision
			}
		}

		if rc != nil {
			rc.Matched.Store(true)
			rc.ReportedHit.Store(true)
		}

		var clauses []p.EvidenceMatchedClause
		var fpHits []p.EvidenceFastPatternHit
		var transforms []string
		phase := "response"
		if pd != nil {
			phase = "request+response"
			if pd.FastHit != nil {
				fpHits = append(fpHits, p.EvidenceFastPatternHit{
					Channel: pd.FastHit.Channel,
					Pattern: pd.FastHit.Pattern,
					Part:    pd.FastHit.Part,
					Offset:  pd.FastHit.Offset,
				})
			}
			for _, c := range pd.Clauses {
				clauses = append(clauses, p.EvidenceMatchedClause{
					Channel: c.Channel, Name: c.Name, Type: c.Type, Part: c.Part,
					Pattern: c.Pattern, Snippet: c.Snippet, OffsetStart: c.OffsetStart, OffsetEnd: c.OffsetEnd,
				})
			}
			transforms = append(transforms, pd.TransformsApplied...)
		}
		if hit, ok := respFastHits[idx]; ok {
			fpHits = append(fpHits, p.EvidenceFastPatternHit{
				Channel: hit.Channel,
				Pattern: hit.Pattern,
				Part:    hit.Part,
				Offset:  hit.Offset,
			})
		}
		for _, c := range evalRes.Clauses {
			clauses = append(clauses, p.EvidenceMatchedClause{
				Channel: c.Channel, Name: c.Name, Type: c.Type, Part: c.Part,
				Pattern: c.Pattern, Snippet: c.Snippet, OffsetStart: c.OffsetStart, OffsetEnd: c.OffsetEnd,
			})
		}
		for _, tr := range evalRes.TransformsApplied {
			transforms = append(transforms, tr)
		}

		// Capture original origin response fields BEFORE WAF rewrite/sanitize mutates resp.
		origStatus := resp.StatusCode
		origHeaders := snapshotHeadersToEvidence(resp.Header)
		origBodyBytes := respBodyBytes

		// Execute response mutation ONLY when not in observe mode and action warrants it.
		rewritten := false
		finalStatus := origStatus
		blockedDecision := decision == "block" || decision == "rate_limit" || decision == "ban_ip" || decision == "sanitize"
		wouldDecision := ""
		reportedDecision := decision
		modeStr := "enforce"
		if effObserve {
			modeStr = "observe"
			wouldDecision = decision
			reportedDecision = "observe"
		} else if shouldEnforceAction {
			switch decision {
			case "sanitize":
				san := tpl.Mitigation.Sanitize
				sanitizedBytes, replCount, sanErr := item.firetpl.SanitizeResponseBody(origBodyBytes)
				var stripHeaders []string
				if san != nil {
					stripHeaders = san.StripHeaders
				}
				if sanErr == nil && (replCount > 0 || len(stripHeaders) > 0) {
					firetpl.ReplaceResponseBody(resp, 0, sanitizedBytes, tpl.Mitigation.ResponseHeaders, stripHeaders)
					respBodyBytes = sanitizedBytes
					rewritten = true
					finalStatus = resp.StatusCode
				}
			case "block", "ban_ip", "rate_limit":
				code := tpl.Mitigation.StatusCode
				if code == 0 {
					code = http.StatusForbidden
					if decision == "rate_limit" {
						code = http.StatusTooManyRequests
					}
				}
				if firetpl.IsNativeGRPCRequest(resp.Request) {
					status, _ := grpcDenialStatus(code)
					if resp.Body != nil {
						_ = resp.Body.Close()
					}
					resp.Body = http.NoBody
					resp.ContentLength = 0
					resp.TransferEncoding = nil
					resp.Trailer = nil
					resp.StatusCode = http.StatusOK
					resp.Status = "200 OK"
					resp.Header.Del("Trailer")
					resp.Header.Del("Content-Encoding")
					resp.Header.Del("Transfer-Encoding")
					resp.Header.Set("Content-Length", "0")
					setGRPCDenialHeaders(resp.Header, status, "response blocked by FireBreak Edge")
				} else if !item.defaultBlockPage || !blockpage.Replace(resp, code, tpl.Mitigation.ResponseHeaders) {
					bodyMsg := tpl.Mitigation.ResponseBody
					if bodyMsg == "" {
						bodyMsg = http.StatusText(code)
					}
					firetpl.ReplaceResponseBody(resp, code, []byte(bodyMsg), tpl.Mitigation.ResponseHeaders, nil)
				}
				rewritten = true
				finalStatus = code
			}
		}

		matchID := uuid.NewString()
		var reqWire []byte
		var reqBody []byte
		var reqTotal int
		var reqTrunc bool
		if rc != nil {
			reqWire = rc.ReqRawWire
			reqBody = rc.ReqBodyBytes
			reqTotal = rc.ReqBodyTotalBytes
			reqTrunc = rc.ReqBodyTruncated
		}
		forensics := p.EvidenceMatchForensics{
			Engine:            d.Engine,
			RuleID:            v.ID,
			Revision:          v.Revision,
			Phase:             phase,
			Decision:          reportedDecision,
			WouldDecision:     wouldDecision,
			FastPatternHits:   fpHits,
			TransformsApplied: transforms,
			MatchedClauses:    clauses,
			ExtractedVars:     evalRes.ExtractedVars,
			FrequencySnapshot: freqSnap,
		}
		ev := BuildRequestEvidence(evCfg, rc, resp.Request, reqSample, reqWire, reqBody, reqTotal, reqTrunc, forensics)
		if ev != nil {
			ev.TraceID = matchID
			AttachResponseToEvidence(ev, evCfg, resp, origBodyBytes, len(peek.WirePeek), peek.Streamed, latencyMS, rewritten, finalStatus)
			ev.HTTPResponse.StatusCode = origStatus
			ev.HTTPResponse.Headers = origHeaders
		}
		evBlob := finalizeEvidenceBlob(ev, redactMode)
		var evID string
		if len(evBlob) > 0 {
			evID = matchID
		}

		event := p.Match{
			RequestAtMs:   requestStartedMs(rc),
			Mode:          modeStr,
			WouldDecision: wouldDecision,
			Evidence:      evBlob,
			EvidenceID:    evID,
			ID:            matchID,
			RuleID:        v.ID,
			Revision:      v.Revision,
			EdgeID:        e.id,
			At:            now,
			Sample:        logged,
			Decision:      reportedDecision,
			Engine:        d.Engine,
			Severity:      d.Severity,
			StrategyLabel: strategyLabel,
			Reason:        d.Name,
			Diagnostics:   d.Diagnostics,
		}
		e.recordEvent(event, blockedDecision, effObserve)
		if rewritten && (decision == "block" || decision == "ban_ip" || decision == "rate_limit") {
			if rc != nil {
				rc.ReportedBlocked.Store(true)
			}
			return nil
		}
	}
	return nil
}

func (e *Engine) evalFireTplFrequency(
	freq *firetpl.FrequencySpec,
	mit firetpl.MitigationSpec,
	observe bool,
	host, ruleID string,
	rev int,
	clientIP, path string,
	headers http.Header,
	vars map[string]string,
	now time.Time,
) (decision string, snap *p.EvidenceFrequencySnapshot, blockCode int) {
	if freq == nil || !freq.Enabled {
		return "", nil, 0
	}
	keyStr := buildFireTplCounterKey(observe, host, ruleID, rev, clientIP, path, headers, vars, freq.Key)
	keySum := sha256.Sum256([]byte(keyStr))
	keyHash := hex.EncodeToString(keySum[:6])

	window := freq.WindowParsed
	if window <= 0 {
		window = 60 * time.Second
	}
	if freq.RatePerSecond > 0 {
		window = time.Second
	}

	shard := &e.shards[shardIndex(keyStr)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	c := shard.counters[keyStr]
	if c == nil {
		if len(shard.counters) >= maxCountersPerShard {
			evictCounterLocked(shard.counters, now)
		}
		c = &counter{ruleTag: ruleTag(ruleID, rev), start: now, window: window}
		shard.counters[keyStr] = c
	}
	c.touched = now
	c.window = window
	if now.Sub(c.start) >= window {
		c.start = now
		c.hits = 0
		c.uniquePaths = nil
	}
	c.hits++

	uniqueCount := 0
	if freq.UniquePaths > 0 && path != "" {
		if c.uniquePaths == nil {
			c.uniquePaths = make(map[string]struct{}, min(freq.UniquePaths+4, 256))
		}
		if len(c.uniquePaths) < 256 {
			c.uniquePaths[path] = struct{}{}
		}
		uniqueCount = len(c.uniquePaths)
	}

	snap = &p.EvidenceFrequencySnapshot{
		Enabled:       true,
		KeyHash:       keyHash,
		Hits:          c.hits,
		WindowSeconds: max(1, int(window.Seconds())),
		Threshold:     freq.Threshold,
		UniquePaths:   uniqueCount,
		RatePerSecond: freq.RatePerSecond,
	}

	if c.blockedUntil.After(now) {
		code := mit.StatusCode
		if code == 0 {
			code = http.StatusForbidden
		}
		if mit.Action == "" {
			return "block", snap, code
		}
		return mit.Action, snap, code
	}

	if freq.RatePerSecond > 0 {
		if c.hits > freq.RatePerSecond {
			return "rate_limit", snap, http.StatusTooManyRequests
		}
		return "pass", snap, 0
	}

	hitThreshold := (freq.Threshold > 0 && c.hits >= freq.Threshold) || (freq.UniquePaths > 0 && uniqueCount >= freq.UniquePaths)
	if hitThreshold {
		if mit.Action == "ban_ip" || mit.BanParsed > 0 {
			dur := mit.BanParsed
			if dur <= 0 {
				dur = 10 * time.Minute
			}
			c.blockedUntil = now.Add(dur)
		}
		code := mit.StatusCode
		if code == 0 {
			code = http.StatusForbidden
		}
		if mit.Action == "" {
			return "block", snap, code
		}
		return mit.Action, snap, code
	}
	return "pass", snap, 0
}

func buildFireTplCounterKey(
	observe bool,
	host, ruleID string,
	rev int,
	clientIP, path string,
	headers http.Header,
	vars map[string]string,
	dims []string,
) string {
	var b strings.Builder
	if observe {
		b.WriteString("ft:1:")
	} else {
		b.WriteString("ft:0:")
	}
	b.WriteString(ruleID)
	b.WriteByte(':')
	b.WriteString(fmt.Sprintf("%d", rev))
	for _, dim := range dims {
		b.WriteByte(':')
		switch {
		case dim == "client_ip":
			b.WriteString("ip=")
			b.WriteString(clientIP)
		case dim == "host":
			b.WriteString("h=")
			b.WriteString(strings.ToLower(host))
		case dim == "path":
			b.WriteString("p=")
			b.WriteString(path)
		case dim == "rule_id":
			b.WriteString("r=")
			b.WriteString(ruleID)
		case strings.HasPrefix(dim, "header:") && headers != nil:
			name := strings.TrimPrefix(dim, "header:")
			b.WriteString("hdr=")
			vals := headers.Values(name)
			if len(vals) == 1 {
				b.WriteString(vals[0])
			} else if len(vals) > 1 {
				if strings.EqualFold(name, "Cookie") {
					b.WriteString(strings.Join(vals, "; "))
				} else {
					b.WriteString(strings.Join(vals, ", "))
				}
			}
		case strings.HasPrefix(dim, "var:") && vars != nil:
			name := strings.TrimPrefix(dim, "var:")
			b.WriteString("var=")
			b.WriteString(vars[name])
		}
	}
	return b.String()
}
