package firetpl

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strings"

	"github.com/yaklang/minirehs"
	sr "github.com/yaklang/yaklang/common/suricata/rule"
)

// FastPatternHit records which prefilter pattern matched for forensic evidence.
type FastPatternHit struct {
	Channel string `json:"channel"` // request | response
	Pattern string `json:"pattern"`
	Part    string `json:"part,omitempty"`
	Offset  int    `json:"offset"`
}

// FastPatternSummary describes extracted or explicit fast_pattern metadata for UI/API preview.
type FastPatternSummary struct {
	Mode          string   `json:"mode"` // explicit | auto | always_eval
	Literals      []string `json:"literals,omitempty"`
	Regexes       []string `json:"regexes,omitempty"`
	BinaryHex     []string `json:"binaryHex,omitempty"`
	CaseSensitive bool     `json:"caseSensitive,omitempty"`
	AlwaysEval    bool     `json:"alwaysEval,omitempty"`
}

type binaryPattern struct {
	ruleIndex int
	label     string
	needle    []byte
	part      string
}

// ChannelPrefilter compiles every active rule's fast_pattern specifications into one
// shared minirehs BackendMVS Database (Fat Teddy SIMD + C99 Glushkov bit-parallel NFA)
// so clean traffic pays O(bytes) single-pass scan cost instead of O(rules * regex).
type ChannelPrefilter struct {
	channel    string
	numRules   int
	db         minirehs.Database
	pool       *ScratchPool
	metas      []PrefilterPatternMeta
	binaries   []binaryPattern
	alwaysEval []int
}

// DatabaseInfo returns underlying minirehs BackendMVS statistics (SIMD, pattern count, NumAlwaysOn).
func (c *ChannelPrefilter) DatabaseInfo() minirehs.DatabaseInfo {
	if c == nil || c.db == nil {
		return minirehs.DatabaseInfo{}
	}
	return c.db.Info()
}

// AlwaysEvalCount returns the number of rules that bypassed prefiltering into alwaysEval.
func (c *ChannelPrefilter) AlwaysEvalCount() int {
	if c == nil {
		return 0
	}
	return len(c.alwaysEval)
}

// PolicyPrefilter owns both Request and Response centralized prefilters for an immutable policy snapshot.
type PolicyPrefilter struct {
	Req               *ChannelPrefilter
	Resp              *ChannelPrefilter
	HasActiveResponse bool
	NeedsNormReqScan  bool
	LoadedFromImage   bool

	anyRespStatus    bool
	activeRespStatus map[int]bool
}

// RespAcceptsStatus reports in O(1) whether any active Response-Only rule (or pending Dual rule)
// can match statusCode, avoiding response body peeking and wire serialization on irrelevant statuses.
func (pf *PolicyPrefilter) RespAcceptsStatus(statusCode int, hasPendingDual bool) bool {
	if pf == nil || !pf.HasActiveResponse {
		return false
	}
	if hasPendingDual || pf.anyRespStatus {
		return true
	}
	return pf.activeRespStatus[statusCode]
}

type PrefilterRuleEntry struct {
	RuleIndex   int
	Engine      string // firetpl | suricata | yak
	ChannelMode ChannelMode
	Compiled    *CompiledTemplate // nil for non-firetpl engines
	SuricataSrc string
	ParsedSuri  *sr.Rule // optional pre-parsed Suricata rule to avoid triple parsing
	RawSource   string
	YakFast     *FastPatternSummary
}

// NewPolicyPrefilter builds centralized Req and Resp BackendMVS prefilters across all active policy rules.
func NewPolicyPrefilter(entries []PrefilterRuleEntry) *PolicyPrefilter {
	return newPolicyPrefilterInternal(entries, "", "")
}

func newPolicyPrefilterInternal(entries []PrefilterRuleEntry, cacheDir, rulesHash string) *PolicyPrefilter {
	maxIdx := 0
	hasResp := false
	needsNorm := false
	anyRespStatus := false
	activeRespStatus := make(map[int]bool)

	for _, e := range entries {
		if e.RuleIndex+1 > maxIdx {
			maxIdx = e.RuleIndex + 1
		}
		if e.Engine == "firetpl" && e.Compiled != nil {
			switch e.Compiled.Mode {
			case ChannelDual:
				hasResp = true
			case ChannelResponseOnly:
				hasResp = true
				if e.Compiled.Template != nil && e.Compiled.Template.Response != nil && len(e.Compiled.Template.Response.Status) > 0 {
					for _, st := range e.Compiled.Template.Response.Status {
						activeRespStatus[st] = true
					}
				} else {
					anyRespStatus = true
				}
			}
			if e.Compiled.Mode == ChannelRequestOnly || e.Compiled.Mode == ChannelDual {
				if e.Compiled.Template.Request != nil && TransformNeedsNormalizedPrefilter(e.Compiled.Template.Request.Transforms) {
					needsNorm = true
				}
			}
		}
	}

	reqBuilder := newChannelPrefilterBuilder("request", maxIdx)
	respBuilder := newChannelPrefilterBuilder("response", maxIdx)

	for _, e := range entries {
		switch e.Engine {
		case "firetpl":
			if e.Compiled == nil || e.Compiled.Mode == ChannelDisabled {
				continue
			}
			if e.Compiled.Mode == ChannelRequestOnly || e.Compiled.Mode == ChannelDual {
				reqBuilder.addSummary(e.RuleIndex, e.Compiled.ReqFastPatterns, e.Compiled.reqFastPart)
			}
			if e.Compiled.Mode == ChannelResponseOnly || e.Compiled.Mode == ChannelDual {
				respBuilder.addSummary(e.RuleIndex, e.Compiled.RespFastPatterns, e.Compiled.respFastPart)
			}
		case "suricata":
			addSuricataPrefilterParsed(reqBuilder, e.RuleIndex, e.SuricataSrc, e.ParsedSuri)
		case "yak":
			if e.YakFast != nil && !e.YakFast.AlwaysEval {
				reqBuilder.addSummary(e.RuleIndex, *e.YakFast, "yak")
			} else {
				reqBuilder.markAlways(e.RuleIndex)
			}
		default:
			reqBuilder.markAlways(e.RuleIndex)
		}
	}

	pf := &PolicyPrefilter{
		Req:               reqBuilder.build(cacheDir, rulesHash),
		Resp:              respBuilder.build(cacheDir, rulesHash),
		HasActiveResponse: hasResp,
		NeedsNormReqScan:  needsNorm,
		anyRespStatus:     anyRespStatus,
		activeRespStatus:  activeRespStatus,
	}
	runtime.SetFinalizer(pf, (*PolicyPrefilter).Close)
	return pf
}

func (pf *PolicyPrefilter) Close() {
	if pf == nil {
		return
	}
	runtime.SetFinalizer(pf, nil)
	if pf.Req != nil {
		pf.Req.Close()
	}
	if pf.Resp != nil {
		pf.Resp.Close()
	}
}

type channelPrefilterBuilder struct {
	channel    string
	numRules   int
	patterns   []minirehs.Pattern
	metas      []PrefilterPatternMeta
	binaries   []binaryPattern
	alwaysEval []int
	alwaysSeen map[int]bool
}

func newChannelPrefilterBuilder(channel string, numRules int) *channelPrefilterBuilder {
	return &channelPrefilterBuilder{
		channel:    channel,
		numRules:   numRules,
		alwaysSeen: map[int]bool{},
	}
}

func (b *channelPrefilterBuilder) markAlways(ruleIndex int) {
	if !b.alwaysSeen[ruleIndex] {
		b.alwaysSeen[ruleIndex] = true
		b.alwaysEval = append(b.alwaysEval, ruleIndex)
	}
}

func (b *channelPrefilterBuilder) addSummary(ruleIndex int, sum FastPatternSummary, part string) {
	if sum.AlwaysEval || (len(sum.Literals) == 0 && len(sum.Regexes) == 0 && len(sum.BinaryHex) == 0) {
		b.markAlways(ruleIndex)
		return
	}
	litCaseless := !sum.CaseSensitive
	added := false
	for _, lit := range sum.Literals {
		if lit == "" {
			continue
		}
		if err := b.tryAddMinirehs(ruleIndex, regexp.QuoteMeta(lit), lit, part, litCaseless); err == nil {
			added = true
		}
	}
	for _, rx := range sum.Regexes {
		if rx == "" {
			continue
		}
		normRx := UnanchorRegexForPrefilter(rx)
		rxCaseless := !sum.CaseSensitive && (sum.Mode == "explicit" || strings.HasPrefix(rx, "(?i)"))
		if err := b.tryAddMinirehs(ruleIndex, normRx, rx, part, rxCaseless); err != nil {
			b.markAlways(ruleIndex)
			return
		}
		added = true
	}
	for _, bx := range sum.BinaryHex {
		raw, err := parseHexPattern(bx)
		if err != nil || len(raw) == 0 {
			b.markAlways(ruleIndex)
			return
		}
		// Only pure-ASCII binary needles (< 0x80) map 1:1 through Go regexp/syntax \xNN inside minirehs.
		// Non-ASCII byte sequences (e.g. Java 0xac 0xed 0x00 0x05) use exact raw byte search to prevent UTF-8 rune false negatives.
		if IsPureASCIINeedle(raw) {
			if err := b.tryAddMinirehsRawBytes(ruleIndex, HexBytesToMinirehsRegex(raw), bx, part); err == nil {
				added = true
				continue
			}
		}
		b.binaries = append(b.binaries, binaryPattern{
			ruleIndex: ruleIndex,
			label:     bx,
			needle:    raw,
			part:      part,
		})
		added = true
	}
	if !added {
		b.markAlways(ruleIndex)
	}
}

func (b *channelPrefilterBuilder) tryAddMinirehs(ruleIndex int, expr, label, part string, caseless bool) error {
	if expr == "" {
		return errors.New("empty expression")
	}
	if _, err := syntax.Parse(expr, syntax.Perl); err != nil {
		return err
	}
	flags := minirehs.FlagDotAll
	if caseless {
		flags |= minirehs.FlagCaseless
	}
	id := minirehs.PatternID(len(b.patterns))
	b.patterns = append(b.patterns, minirehs.Pattern{
		ID:    id,
		Expr:  expr,
		Flags: flags,
	})
	b.metas = append(b.metas, PrefilterPatternMeta{
		RuleIndex: ruleIndex,
		Label:     label,
		Part:      part,
	})
	return nil
}

func (b *channelPrefilterBuilder) tryAddMinirehsRawBytes(ruleIndex int, hexExpr, label, part string) error {
	id := minirehs.PatternID(len(b.patterns))
	b.patterns = append(b.patterns, minirehs.Pattern{
		ID:    id,
		Expr:  hexExpr,
		Flags: minirehs.FlagDotAll,
	})
	b.metas = append(b.metas, PrefilterPatternMeta{
		RuleIndex: ruleIndex,
		Label:     label,
		Part:      part,
	})
	return nil
}

func (b *channelPrefilterBuilder) build(cacheDir, rulesHash string) *ChannelPrefilter {
	cp := &ChannelPrefilter{
		channel:    b.channel,
		numRules:   b.numRules,
		metas:      b.metas,
		binaries:   b.binaries,
		alwaysEval: b.alwaysEval,
	}
	if len(b.patterns) > 0 {
		db, err := compileOrCacheChannelDB(
			cacheDir,
			rulesHash,
			b.channel,
			b.patterns,
			minirehs.WithBackend(minirehs.BackendMVS),
			minirehs.WithReportLocation(false),
			minirehs.WithMinLiteralLen(2),
		)
		if err != nil {
			// Fail-open into alwaysEval rather than breaking policy load; rules themselves still execute.
			seen := map[int]bool{}
			for _, idx := range b.alwaysEval {
				seen[idx] = true
			}
			for _, meta := range b.metas {
				if !seen[meta.RuleIndex] {
					seen[meta.RuleIndex] = true
					cp.alwaysEval = append(cp.alwaysEval, meta.RuleIndex)
				}
			}
		} else {
			cp.db = db
			cp.pool = NewScratchPool(db)
		}
	}
	return cp
}

func (c *ChannelPrefilter) Close() {
	if c == nil {
		return
	}
	if c.pool != nil {
		c.pool.Close()
		c.pool = nil
	}
	if c.db != nil {
		_ = c.db.Close()
		c.db = nil
	}
}

// Scan finds all candidate rule indices and matching fast_pattern hits for data.
// When normalizedData is non-empty, both raw wire and decoded bytes are scanned in
// one prefilter pass each so URL/HTML-entity evasions cannot bypass fast_pattern.
func (c *ChannelPrefilter) Scan(data []byte, normalizedData []byte) ([]int, map[int]FastPatternHit) {
	if c == nil || c.numRules == 0 {
		return nil, nil
	}
	var candidates []int
	seen := make([]bool, c.numRules)
	var hits map[int]FastPatternHit
	recordHit := func(idx int, label, part string, offset int) {
		if idx < 0 || idx >= c.numRules {
			return
		}
		if !seen[idx] {
			seen[idx] = true
			candidates = append(candidates, idx)
			if hits == nil {
				hits = make(map[int]FastPatternHit, 4)
			}
			hits[idx] = FastPatternHit{
				Channel: c.channel,
				Pattern: label,
				Part:    part,
				Offset:  offset,
			}
		}
	}

	if c.db != nil {
		var sc minirehs.Scratch
		if c.pool != nil {
			sc, _ = c.pool.Get()
		}
		if sc == nil {
			sc, _ = c.db.NewScratch()
		}
		if sc != nil {
			scanOne := func(buf []byte) {
				if len(buf) == 0 {
					return
				}
				_ = c.db.Scan(buf, sc, func(m minirehs.Match) bool {
					if int(m.ID) < len(c.metas) {
						meta := c.metas[m.ID]
						recordHit(meta.RuleIndex, meta.Label, meta.Part, m.From)
					}
					return true
				})
			}
			scanOne(data)
			if len(normalizedData) > 0 && !bytes.Equal(normalizedData, data) {
				scanOne(normalizedData)
			}
			if c.pool != nil {
				c.pool.Put(sc)
			} else {
				_ = sc.Close()
			}
		} else {
			for _, meta := range c.metas {
				recordHit(meta.RuleIndex, meta.Label, meta.Part, -1)
			}
		}
	}

	for _, bp := range c.binaries {
		if seen[bp.ruleIndex] {
			continue
		}
		if off := bytes.Index(data, bp.needle); off >= 0 {
			recordHit(bp.ruleIndex, bp.label, bp.part, off)
		} else if len(normalizedData) > 0 {
			if off2 := bytes.Index(normalizedData, bp.needle); off2 >= 0 {
				recordHit(bp.ruleIndex, bp.label, bp.part, off2)
			}
		}
	}

	for _, idx := range c.alwaysEval {
		if idx >= 0 && idx < c.numRules && !seen[idx] {
			seen[idx] = true
			candidates = append(candidates, idx)
		}
	}
	if len(candidates) > 1 {
		slices.Sort(candidates)
	}
	return candidates, hits
}

// extractStageFastPattern computes the sound FastPatternSummary for a request or response stage.
func extractStageFastPattern(fp *FastPatternSpec, transforms []string, cond string, matchers []MatcherSpec) (FastPatternSummary, string) {
	if !fp.Empty() {
		return FastPatternSummary{
			Mode:          "explicit",
			Literals:      append([]string(nil), fp.Literals...),
			Regexes:       append([]string(nil), fp.Regex...),
			BinaryHex:     append([]string(nil), fp.Binary...),
			CaseSensitive: !fp.FoldCase(),
		}, fp.Part
	}
	if TransformOpaqueToRawPrefilter(transforms) || len(matchers) == 0 {
		return FastPatternSummary{Mode: "always_eval", AlwaysEval: true}, ""
	}

	// Sound auto-extraction across matchers:
	if cond == "" {
		cond = "and"
	}
	if cond == "and" {
		// Prioritize any matcher explicitly marked fast_pattern: true, otherwise choose the strongest single matcher.
		bestIdx := -1
		bestScore := -1
		var bestSummary FastPatternSummary
		bestPart := ""
		for i, m := range matchers {
			if m.Negative {
				continue
			}
			sum, ok := extractMatcherFastPattern(m)
			if !ok {
				continue
			}
			score := scoreSummary(sum)
			if m.FastPattern {
				score += 10000
			}
			if score > bestScore {
				bestIdx = i
				bestScore = score
				bestSummary = sum
				bestPart = m.Part
			}
		}
		if bestIdx >= 0 {
			bestSummary.Mode = "auto"
			return bestSummary, bestPart
		}
		return FastPatternSummary{Mode: "always_eval", AlwaysEval: true}, ""
	}

	// cond == "or": EVERY branch must yield a sound fast_pattern, otherwise always_eval.
	var combined FastPatternSummary
	combined.Mode = "auto"
	allCS := true
	for _, m := range matchers {
		if m.Negative {
			return FastPatternSummary{Mode: "always_eval", AlwaysEval: true}, ""
		}
		sum, ok := extractMatcherFastPattern(m)
		if !ok {
			return FastPatternSummary{Mode: "always_eval", AlwaysEval: true}, ""
		}
		if !sum.CaseSensitive {
			allCS = false
		}
		combined.Literals = append(combined.Literals, sum.Literals...)
		combined.Regexes = append(combined.Regexes, sum.Regexes...)
		combined.BinaryHex = append(combined.BinaryHex, sum.BinaryHex...)
	}
	combined.CaseSensitive = allCS
	if len(combined.Literals)+len(combined.Regexes)+len(combined.BinaryHex) == 0 ||
		len(combined.Literals)+len(combined.Regexes)+len(combined.BinaryHex) > MaxFastPatternsPerRule {
		return FastPatternSummary{Mode: "always_eval", AlwaysEval: true}, ""
	}
	return combined, ""
}

func extractMatcherFastPattern(m MatcherSpec) (FastPatternSummary, bool) {
	if m.Negative {
		return FastPatternSummary{}, false
	}
	// Source IP is stripped from rawWire (X-Firebreak-Real-IP removed in SampleFromHTTPRequest),
	// so part:"ip" rules MUST NOT rely on rawWire prefiltering (fixes emergency IP rule false negatives).
	switch m.Part {
	case "ip", "client_ip", "remote_ip":
		return FastPatternSummary{}, false
	}
	cs := !m.CaseInsensitive
	switch m.Type {
	case "word":
		if len(m.Words) == 0 || len(m.Words) > MaxFastPatternsPerRule {
			return FastPatternSummary{}, false
		}
		if m.Condition == "and" {
			best := m.Words[0]
			for _, w := range m.Words[1:] {
				if len(w) > len(best) {
					best = w
				}
			}
			if len(best) < 2 {
				return FastPatternSummary{}, false
			}
			return FastPatternSummary{Literals: []string{best}, CaseSensitive: cs}, true
		}
		for _, w := range m.Words {
			if len(w) < 2 {
				return FastPatternSummary{}, false
			}
		}
		return FastPatternSummary{Literals: append([]string(nil), m.Words...), CaseSensitive: cs}, true
	case "regex":
		if len(m.Regex) == 0 || len(m.Regex) > MaxFastPatternsPerRule {
			return FastPatternSummary{}, false
		}
		prefix := ""
		if m.CaseInsensitive {
			prefix = "(?i)"
		}
		if m.Condition == "and" {
			bestLit := ""
			for _, rx := range m.Regex {
				if lit := longestLiteralFromRegex(rx); len(lit) > len(bestLit) {
					bestLit = lit
				}
			}
			if len(bestLit) >= 2 {
				return FastPatternSummary{Literals: []string{bestLit}, CaseSensitive: cs}, true
			}
			for _, rx := range m.Regex {
				if _, err := regexp.Compile(rx); err == nil {
					return FastPatternSummary{Regexes: []string{prefix + rx}, CaseSensitive: cs}, true
				}
			}
			return FastPatternSummary{}, false
		}
		var lits, regexes []string
		for _, rx := range m.Regex {
			if lit := longestLiteralFromRegex(rx); len(lit) >= 2 {
				lits = append(lits, lit)
			} else if _, err := regexp.Compile(rx); err == nil {
				regexes = append(regexes, prefix+rx)
			} else {
				return FastPatternSummary{}, false
			}
		}
		return FastPatternSummary{Literals: lits, Regexes: regexes, CaseSensitive: cs}, true
	case "binary":
		if len(m.Binary) == 0 || len(m.Binary) > MaxFastPatternsPerRule || m.Condition == "and" {
			if m.Condition == "and" && len(m.Binary) > 0 {
				return FastPatternSummary{BinaryHex: []string{m.Binary[0]}, CaseSensitive: true}, true
			}
			return FastPatternSummary{}, false
		}
		return FastPatternSummary{BinaryHex: append([]string(nil), m.Binary...), CaseSensitive: true}, true
	case "glob":
		if m.Condition == "and" && len(m.Glob) > 0 {
			if lit := longestGlobLiteral(m.Glob[0]); len(lit) >= 2 {
				return FastPatternSummary{Literals: []string{lit}, CaseSensitive: cs}, true
			}
		}
		var lits []string
		for _, g := range m.Glob {
			lit := longestGlobLiteral(g)
			if len(lit) < 2 {
				return FastPatternSummary{}, false
			}
			lits = append(lits, lit)
		}
		return FastPatternSummary{Literals: lits, CaseSensitive: cs}, len(lits) > 0
	default:
		return FastPatternSummary{}, false
	}
}

func scoreSummary(s FastPatternSummary) int {
	score := 0
	for _, l := range s.Literals {
		score += len(l) * 10
	}
	score += len(s.BinaryHex) * 20
	if len(s.Regexes) > 0 {
		score += 5
	}
	return score
}

func longestGlobLiteral(glob string) string {
	best := ""
	cur := strings.Builder{}
	for i := 0; i < len(glob); i++ {
		switch glob[i] {
		case '*', '?', '[', ']', '{', '}':
			if cur.Len() > len(best) {
				best = cur.String()
			}
			cur.Reset()
		default:
			cur.WriteByte(glob[i])
		}
	}
	if cur.Len() > len(best) {
		best = cur.String()
	}
	return best
}

func longestLiteralFromRegex(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	return extractNecessaryLiteral(re)
}

func extractNecessaryLiteral(re *syntax.Regexp) string {
	if re == nil {
		return ""
	}
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCapture:
		if len(re.Sub) > 0 {
			return extractNecessaryLiteral(re.Sub[0])
		}
	case syntax.OpConcat:
		best := ""
		cur := strings.Builder{}
		for _, sub := range re.Sub {
			if sub.Op == syntax.OpLiteral {
				cur.WriteString(string(sub.Rune))
				continue
			}
			if cur.Len() > len(best) {
				best = cur.String()
			}
			cur.Reset()
			if inner := extractNecessaryLiteral(sub); len(inner) > len(best) {
				best = inner
			}
		}
		if cur.Len() > len(best) {
			best = cur.String()
		}
		return best
	case syntax.OpPlus, syntax.OpRepeat:
		if (re.Op == syntax.OpPlus || re.Min >= 1) && len(re.Sub) > 0 {
			return extractNecessaryLiteral(re.Sub[0])
		}
	}
	return ""
}

func parseHexPattern(raw string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "|", "", "\t", "", "\n", "", "\r", "").Replace(strings.TrimSpace(raw))
	if cleaned == "" || len(cleaned)%2 != 0 {
		return nil, errors.New("hex pattern must have even length")
	}
	out, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid hex bytes: %w", err)
	}
	return out, nil
}

func addSuricataPrefilterParsed(b *channelPrefilterBuilder, ruleIndex int, source string, parsed *sr.Rule) {
	r := parsed
	if r == nil {
		if strings.TrimSpace(source) == "" {
			b.markAlways(ruleIndex)
			return
		}
		rules, err := sr.ParseStrictRule(source)
		if err != nil || len(rules) != 1 {
			b.markAlways(ruleIndex)
			return
		}
		r = rules[0]
	}
	if r.ContentRuleConfig == nil {
		b.markAlways(ruleIndex)
		return
	}
	var bestBytes []byte
	var explicitFP []byte
	for _, cr := range r.ContentRuleConfig.ContentRules {
		if cr.Negative || len(cr.Content) < 2 || cr.Base64Data || cr.Base64Decode != "" {
			continue
		}
		if len(cr.Transforms) > 0 {
			continue
		}
		if cr.FastPattern {
			explicitFP = cr.Content
			break
		}
		if len(cr.Content) > len(bestBytes) {
			bestBytes = cr.Content
		}
	}
	chosen := explicitFP
	if len(chosen) == 0 {
		chosen = bestBytes
	}
	if len(chosen) < 2 {
		b.markAlways(ruleIndex)
		return
	}
	if isPrintableASCIISlice(chosen) {
		if err := b.tryAddMinirehs(ruleIndex, regexp.QuoteMeta(string(chosen)), string(chosen), "suricata", true); err == nil {
			return
		}
	}
	if IsPureASCIINeedle(chosen) {
		if err := b.tryAddMinirehsRawBytes(ruleIndex, HexBytesToMinirehsRegex(chosen), hex.EncodeToString(chosen), "suricata"); err == nil {
			return
		}
	}
	b.binaries = append(b.binaries, binaryPattern{
		ruleIndex: ruleIndex,
		label:     hex.EncodeToString(chosen),
		needle:    append([]byte(nil), chosen...),
		part:      "suricata",
	})
}

func isPrintableASCIISlice(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
