package firetpl

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/gobwas/glob"
	"github.com/yaklang/minirehs"
)

type cachedReqTransform struct {
	value   string
	applied []string
}

// RequestInput provides normalized & multipart views of an HTTP request for FireTpl evaluation.
type RequestInput struct {
	BodyExcluded bool
	IP           string
	Host         string
	Method       string
	Path         string
	RawURI       string
	Query        string
	Proto        string
	UserAgent    string
	Cookie       string
	Referer      string
	ContentType  string
	HeaderBlock  string
	Headers      http.Header
	Body         string
	Raw          string
	Multipart    *MultipartView

	transformMemo map[string]cachedReqTransform
}

// ResponseInput provides origin response headers, bounded decoded body, status code, and latency.
type ResponseInput struct {
	StatusCode  int
	LatencyMS   int
	ContentType string
	HeaderBlock string
	Headers     http.Header
	Body        string
	Raw         string
}

type MatchedClause struct {
	Channel     string `json:"channel"`
	Name        string `json:"name,omitempty"`
	Type        string `json:"type"`
	Part        string `json:"part,omitempty"`
	Pattern     string `json:"pattern"`
	Snippet     string `json:"snippet,omitempty"`
	OffsetStart int    `json:"offset_start"`
	OffsetEnd   int    `json:"offset_end"`
}

type EvalResult struct {
	Matched           bool
	Clauses           []MatchedClause
	ExtractedVars     map[string]string
	TransformsApplied []string
}

type compiledMatcher struct {
	spec         MatcherSpec
	regexes      []*CompiledRegex
	words        []string
	binaries     [][]byte
	binaryLabels []string
	globs        []glob.Glob
	statusSet    map[int]bool
}

type compiledExtractor struct {
	spec    ExtractorSpec
	regexes []*CompiledRegex
}

// CompileOptions controls eager vs lazy PCRE2 instantiation during template compilation.
type CompileOptions struct {
	// LazyRegex defers underlying PCRE2 compilation until a rule passes BackendMVS prefiltering
	// (used on Edge when loading Core-validated policies backed by .rehs binary images).
	LazyRegex bool
}

// CompiledTemplate is the immutable compiled form of a single firebreak-tpl/v1 rule.
type CompiledTemplate struct {
	Template         *Template
	Mode             ChannelMode
	ReqFastPatterns  FastPatternSummary
	RespFastPatterns FastPatternSummary
	reqFastPart      string
	respFastPart     string

	reqTransformKey string
	reqMethods      map[string]bool
	reqPathInclude  []glob.Glob
	reqPathExclude  []glob.Glob
	reqMatchers     []compiledMatcher
	reqExtractors   []compiledExtractor

	respStatusSet  map[int]bool
	respMatchers   []compiledMatcher
	respExtractors []compiledExtractor

	sanitizeOnce    sync.Once
	spanSanitizer   *SinglePassSpanSanitizer
	sanitizeCanSpan bool
}

// CompileYAML parses YAML source and compiles matchers, extractors, PCRE2 regexes,
// and channel-resolved fast_pattern summaries.
func CompileYAML(raw string, global ChannelConfig) (*CompiledTemplate, error) {
	return CompileYAMLWithOptions(raw, global, CompileOptions{})
}

// CompileYAMLWithOptions parses YAML source and compiles with caller-supplied CompileOptions.
func CompileYAMLWithOptions(raw string, global ChannelConfig, opts CompileOptions) (*CompiledTemplate, error) {
	tpl, err := ParseYAML(raw)
	if err != nil {
		return nil, err
	}
	return CompileTemplateWithOptions(tpl, global, opts)
}

func CompileTemplate(tpl *Template, global ChannelConfig) (*CompiledTemplate, error) {
	return CompileTemplateWithOptions(tpl, global, CompileOptions{})
}

func CompileTemplateWithOptions(tpl *Template, global ChannelConfig, opts CompileOptions) (*CompiledTemplate, error) {
	if tpl == nil {
		return nil, fmt.Errorf("firetpl template is nil")
	}
	ct := &CompiledTemplate{
		Template: tpl,
		Mode:     ResolveChannelMode(tpl.Request != nil, tpl.Response != nil, tpl.Meta, global),
	}

	if tpl.Request != nil {
		if len(tpl.Request.Transforms) > 0 {
			ct.reqTransformKey = strings.Join(tpl.Request.Transforms, ",")
		}
		if len(tpl.Request.Methods) > 0 {
			ct.reqMethods = make(map[string]bool, len(tpl.Request.Methods))
			for _, m := range tpl.Request.Methods {
				ct.reqMethods[strings.ToUpper(strings.TrimSpace(m))] = true
			}
		}
		if tpl.Request.Paths != nil {
			for _, p := range tpl.Request.Paths.Include {
				g, err := glob.Compile(p)
				if err != nil {
					return nil, fmt.Errorf("request.paths.include glob (%s)：%w", p, err)
				}
				ct.reqPathInclude = append(ct.reqPathInclude, g)
			}
			for _, p := range tpl.Request.Paths.Exclude {
				g, err := glob.Compile(p)
				if err != nil {
					return nil, fmt.Errorf("request.paths.exclude glob (%s)：%w", p, err)
				}
				ct.reqPathExclude = append(ct.reqPathExclude, g)
			}
		}
		for _, m := range tpl.Request.Matchers {
			cm, err := compileMatcher(m, opts.LazyRegex)
			if err != nil {
				return nil, fmt.Errorf("request.matchers (%s)：%w", m.Name, err)
			}
			ct.reqMatchers = append(ct.reqMatchers, cm)
		}
		for _, ex := range tpl.Request.Extractors {
			ce, err := compileExtractor(ex, opts.LazyRegex)
			if err != nil {
				return nil, fmt.Errorf("request.extractors (%s)：%w", ex.Name, err)
			}
			ct.reqExtractors = append(ct.reqExtractors, ce)
		}
		ct.ReqFastPatterns, ct.reqFastPart = extractStageFastPattern(
			tpl.Request.FastPattern,
			tpl.Request.Transforms,
			tpl.Request.MatchersCondition,
			tpl.Request.Matchers,
		)
	}

	if tpl.Response != nil {
		if len(tpl.Response.Status) > 0 {
			ct.respStatusSet = make(map[int]bool, len(tpl.Response.Status))
			for _, st := range tpl.Response.Status {
				ct.respStatusSet[st] = true
			}
		}
		for _, m := range tpl.Response.Matchers {
			cm, err := compileMatcher(m, opts.LazyRegex)
			if err != nil {
				return nil, fmt.Errorf("response.matchers (%s)：%w", m.Name, err)
			}
			ct.respMatchers = append(ct.respMatchers, cm)
		}
		for _, ex := range tpl.Response.Extractors {
			ce, err := compileExtractor(ex, opts.LazyRegex)
			if err != nil {
				return nil, fmt.Errorf("response.extractors (%s)：%w", ex.Name, err)
			}
			ct.respExtractors = append(ct.respExtractors, ce)
		}
		ct.RespFastPatterns, ct.respFastPart = extractStageFastPattern(
			tpl.Response.FastPattern,
			tpl.Response.Transforms,
			tpl.Response.MatchersCondition,
			tpl.Response.Matchers,
		)
	}
	return ct, nil
}

func compileMatcher(m MatcherSpec, lazyRegex bool) (compiledMatcher, error) {
	cm := compiledMatcher{spec: m}
	switch m.Type {
	case "word":
		cm.words = make([]string, len(m.Words))
		for i, w := range m.Words {
			if m.CaseInsensitive {
				cm.words[i] = strings.ToLower(w)
			} else {
				cm.words[i] = w
			}
		}
	case "regex":
		cm.regexes = make([]*CompiledRegex, 0, len(m.Regex))
		for _, rx := range m.Regex {
			var cr *CompiledRegex
			var err error
			if lazyRegex {
				cr, err = CompilePCRELazy(rx, m.CaseInsensitive)
			} else {
				cr, err = CompilePCRE(rx, m.CaseInsensitive)
			}
			if err != nil {
				return cm, err
			}
			cm.regexes = append(cm.regexes, cr)
		}
	case "binary":
		for _, bx := range m.Binary {
			b, err := parseHexPattern(bx)
			if err != nil {
				return cm, err
			}
			cm.binaries = append(cm.binaries, b)
			cm.binaryLabels = append(cm.binaryLabels, bx)
		}
	case "glob":
		for _, gp := range m.Glob {
			pat := gp
			if m.CaseInsensitive {
				pat = strings.ToLower(pat)
			}
			g, err := glob.Compile(pat)
			if err != nil {
				return cm, err
			}
			cm.globs = append(cm.globs, g)
		}
	case "status":
		cm.statusSet = make(map[int]bool, len(m.Status))
		for _, st := range m.Status {
			cm.statusSet[st] = true
		}
	}
	return cm, nil
}

func compileExtractor(ex ExtractorSpec, lazyRegex bool) (compiledExtractor, error) {
	ce := compiledExtractor{spec: ex}
	if ex.Type == "regex" {
		for _, rx := range ex.Regex {
			var cr *CompiledRegex
			var err error
			if lazyRegex {
				cr, err = CompilePCRELazy(rx, false)
			} else {
				cr, err = CompilePCRE(rx, false)
			}
			if err != nil {
				return ce, err
			}
			ce.regexes = append(ce.regexes, cr)
		}
	}
	return ce, nil
}

// EvalRequest evaluates the request stage (method/path gate + transforms + matchers + extractors).
func (ct *CompiledTemplate) EvalRequest(in *RequestInput) (EvalResult, error) {
	if ct == nil || ct.Template.Request == nil || in == nil {
		return EvalResult{}, nil
	}
	req := ct.Template.Request
	if len(ct.reqMethods) > 0 && !ct.reqMethods[strings.ToUpper(in.Method)] {
		return EvalResult{}, nil
	}
	pathVal := in.Path
	for _, ex := range ct.reqPathExclude {
		if ex.Match(pathVal) {
			return EvalResult{}, nil
		}
	}
	if len(ct.reqPathInclude) > 0 {
		ok := false
		for _, inc := range ct.reqPathInclude {
			if inc.Match(pathVal) {
				ok = true
				break
			}
		}
		if !ok {
			return EvalResult{}, nil
		}
	}

	res := EvalResult{Matched: true}
	var appliedAll []string
	resolveReqPart := func(part string) string {
		raw := reqPartValue(in, part)
		if len(req.Transforms) > 0 && raw != "" && !strings.HasPrefix(part, "multipart_file_head") && part != "method" {
			cacheKey := part + "|" + ct.reqTransformKey
			if in.transformMemo != nil {
				if hit, ok := in.transformMemo[cacheKey]; ok {
					for _, a := range hit.applied {
						appliedAll = appendUniqueStr(appliedAll, a)
					}
					return hit.value
				}
			}
			tVal, app := ApplyTransforms(raw, req.Transforms)
			if in.transformMemo == nil {
				in.transformMemo = make(map[string]cachedReqTransform, 4)
			}
			in.transformMemo[cacheKey] = cachedReqTransform{value: tVal, applied: app}
			for _, a := range app {
				appliedAll = appendUniqueStr(appliedAll, a)
			}
			return tVal
		}
		return raw
	}

	if len(ct.reqMatchers) > 0 {
		cond := req.MatchersCondition
		matchedAny := false
		matchedAll := true
		for _, m := range ct.reqMatchers {
			if in.BodyExcluded && (m.spec.Part == "body" || m.spec.Part == "request_body" || strings.HasPrefix(m.spec.Part, "multipart_")) {
				matchedAll = false
				if cond == "and" {
					return EvalResult{}, nil
				}
				continue
			}
			subject := resolveReqPart(m.spec.Part)
			ok, clause, err := evalMatcher("request", m, subject, in, nil)
			if err != nil {
				return EvalResult{}, err
			}
			if ok {
				matchedAny = true
				if clause != nil {
					res.Clauses = append(res.Clauses, *clause)
				}
			} else {
				matchedAll = false
				if cond == "and" {
					return EvalResult{}, nil
				}
			}
		}
		if cond == "or" {
			res.Matched = matchedAny
		} else {
			res.Matched = matchedAll
		}
		if !res.Matched {
			return EvalResult{}, nil
		}
	}

	res.TransformsApplied = appliedAll
	if len(ct.reqExtractors) > 0 {
		vars, err := runExtractors(ct.reqExtractors, resolveReqPart, in.Headers)
		if err != nil {
			return EvalResult{}, err
		}
		if len(vars) > 0 {
			res.ExtractedVars = vars
		}
	}
	return res, nil
}

// EvalResponse evaluates status, latency, content-type, response matchers, and extractors.
func (ct *CompiledTemplate) EvalResponse(in *ResponseInput, reqVars map[string]string) (EvalResult, error) {
	if ct == nil || ct.Template.Response == nil || in == nil {
		return EvalResult{}, nil
	}
	resp := ct.Template.Response
	if len(ct.respStatusSet) > 0 && !ct.respStatusSet[in.StatusCode] {
		return EvalResult{}, nil
	}
	if resp.ContentTypes != nil {
		skip, _ := ShouldSkipResponseBody(&http.Response{
			StatusCode: in.StatusCode,
			Header:     http.Header{"Content-Type": {in.ContentType}},
		}, resp.ContentTypes)
		if skip {
			return EvalResult{}, nil
		}
	}
	if resp.LatencyMS != nil {
		if resp.LatencyMS.Min > 0 && in.LatencyMS < resp.LatencyMS.Min {
			return EvalResult{}, nil
		}
		if resp.LatencyMS.Max > 0 && in.LatencyMS > resp.LatencyMS.Max {
			return EvalResult{}, nil
		}
	}

	res := EvalResult{Matched: true}
	var appliedAll []string
	resolveRespPart := func(part string) string {
		raw := respPartValue(in, part)
		if len(resp.Transforms) > 0 && raw != "" && part != "status" && part != "status_code" && part != "latency_ms" {
			tVal, app := ApplyTransforms(raw, resp.Transforms)
			for _, a := range app {
				appliedAll = appendUniqueStr(appliedAll, a)
			}
			return tVal
		}
		return raw
	}

	if len(ct.respMatchers) > 0 {
		cond := resp.MatchersCondition
		matchedAny := false
		matchedAll := true
		for _, m := range ct.respMatchers {
			subject := resolveRespPart(m.spec.Part)
			ok, clause, err := evalMatcher("response", m, subject, nil, in)
			if err != nil {
				return EvalResult{}, err
			}
			if ok {
				matchedAny = true
				if clause != nil {
					res.Clauses = append(res.Clauses, *clause)
				}
			} else {
				matchedAll = false
				if cond == "and" {
					return EvalResult{}, nil
				}
			}
		}
		if cond == "or" {
			res.Matched = matchedAny
		} else {
			res.Matched = matchedAll
		}
		if !res.Matched {
			return EvalResult{}, nil
		}
	}

	res.TransformsApplied = appliedAll
	vars := make(map[string]string, len(reqVars))
	for k, v := range reqVars {
		vars[k] = v
	}
	if len(ct.respExtractors) > 0 {
		exVars, err := runExtractors(ct.respExtractors, resolveRespPart, in.Headers)
		if err != nil {
			return EvalResult{}, err
		}
		for k, v := range exVars {
			vars[k] = v
		}
	}
	if len(vars) > 0 {
		res.ExtractedVars = vars
	}
	return res, nil
}

func (ct *CompiledTemplate) initSpanSanitizer() {
	var pats []minirehs.Pattern
	for _, m := range ct.respMatchers {
		if m.spec.Negative {
			continue
		}
		flags := minirehs.FlagDotAll
		if m.spec.CaseInsensitive {
			flags |= minirehs.FlagCaseless
		}
		switch m.spec.Type {
		case "regex":
			for _, rx := range m.spec.Regex {
				if _, err := regexp.Compile(rx); err != nil {
					ct.sanitizeCanSpan = false
					return
				}
				pats = append(pats, minirehs.Pattern{
					ID:    minirehs.PatternID(len(pats)),
					Expr:  NormalizeRegexForMVS(rx, false),
					Flags: flags,
				})
			}
		case "word":
			for _, w := range m.spec.Words {
				if w == "" {
					continue
				}
				pats = append(pats, minirehs.Pattern{
					ID:    minirehs.PatternID(len(pats)),
					Expr:  regexp.QuoteMeta(w),
					Flags: flags,
				})
			}
		default:
			ct.sanitizeCanSpan = false
			return
		}
	}
	if len(pats) == 0 {
		return
	}
	if san, err := CompileSpanSanitizer(pats); err == nil && san != nil {
		ct.spanSanitizer = san
		ct.sanitizeCanSpan = true
	}
}

// SanitizeResponseBody redacts matched patterns inside body when mitigation.action == "sanitize".
// When all response matchers are RE2-compatible, a single-pass minirehs BackendMVS span database
// replaces all matches in O(len(body)) instead of running multiple sequential PCRE2 FindAll passes.
func (ct *CompiledTemplate) SanitizeResponseBody(body []byte) ([]byte, int, error) {
	if ct == nil || ct.Template.Mitigation.Action != "sanitize" || ct.Template.Mitigation.Sanitize == nil {
		return body, 0, nil
	}
	san := ct.Template.Mitigation.Sanitize
	if !san.ReplaceMatches || len(body) == 0 {
		return body, 0, nil
	}
	mask := []byte(san.Mask)
	if len(mask) == 0 {
		mask = []byte("[REDACTED_BY_FIREBREAK]")
	}
	ct.sanitizeOnce.Do(ct.initSpanSanitizer)
	if ct.sanitizeCanSpan && ct.spanSanitizer != nil {
		if out, cnt, ok := ct.spanSanitizer.ReplaceAll(body, mask, MaxSanitizeReplacements); ok {
			return out, cnt, nil
		}
	}
	out := body
	total := 0
	for _, m := range ct.respMatchers {
		if m.spec.Negative {
			continue
		}
		switch m.spec.Type {
		case "regex":
			for _, re := range m.regexes {
				next, cnt, err := re.ReplaceAll(out, mask)
				if err != nil {
					return out, total, err
				}
				out = next
				total += cnt
			}
		case "word":
			for _, w := range m.spec.Words {
				if w == "" {
					continue
				}
				if bytes.Contains(out, []byte(w)) {
					total += bytes.Count(out, []byte(w))
					out = bytes.ReplaceAll(out, []byte(w), mask)
				}
			}
		}
	}
	return out, total, nil
}

// indexWord finds word inside subject with zero heap allocations even when caseInsensitive is true
// (cm.words is pre-lowercased at compile time when CaseInsensitive is true).
func indexWord(subject, word string, caseInsensitive bool) int {
	if !caseInsensitive {
		return strings.Index(subject, word)
	}
	n := len(word)
	if n == 0 {
		return 0
	}
	if len(subject) < n {
		return -1
	}
	// Fast ASCII case-fold check; falls back to EqualFold only on non-ASCII bytes.
	c0 := word[0]
	isASCII0 := c0 < 0x80
	u0 := c0
	if c0 >= 'a' && c0 <= 'z' {
		u0 = c0 - ('a' - 'A')
	}
	limit := len(subject) - n
	for i := 0; i <= limit; i++ {
		b := subject[i]
		if isASCII0 {
			if b != c0 && b != u0 {
				continue
			}
		}
		if strings.EqualFold(subject[i:i+n], word) {
			return i
		}
	}
	return -1
}

func evalMatcher(channel string, cm compiledMatcher, subject string, reqIn *RequestInput, respIn *ResponseInput) (bool, *MatchedClause, error) {
	m := cm.spec
	rawMatched := false
	var clause *MatchedClause

	switch m.Type {
	case "word":
		if m.Condition == "and" {
			all := len(cm.words) > 0
			lastIdx := -1
			lastWord := ""
			for i, w := range cm.words {
				idx := indexWord(subject, w, m.CaseInsensitive)
				if idx < 0 {
					all = false
					break
				}
				lastIdx = idx
				lastWord = m.Words[i]
			}
			if all {
				rawMatched = true
				clause = buildClause(channel, m, lastWord, subject, lastIdx, lastIdx+len(lastWord))
			}
		} else {
			for i, w := range cm.words {
				if idx := indexWord(subject, w, m.CaseInsensitive); idx >= 0 {
					rawMatched = true
					clause = buildClause(channel, m, m.Words[i], subject, idx, idx+len(w))
					break
				}
			}
		}
	case "regex":
		subjBytes := []byte(subject)
		if m.Condition == "and" {
			all := len(cm.regexes) > 0
			var lastClause *MatchedClause
			for _, re := range cm.regexes {
				ok, s, e, err := re.FindSpan(subjBytes)
				if err != nil {
					return false, nil, err
				}
				if !ok {
					all = false
					break
				}
				lastClause = buildClause(channel, m, re.Pattern(), subject, s, e)
			}
			if all {
				rawMatched = true
				clause = lastClause
			}
		} else {
			for _, re := range cm.regexes {
				ok, s, e, err := re.FindSpan(subjBytes)
				if err != nil {
					return false, nil, err
				}
				if ok {
					rawMatched = true
					clause = buildClause(channel, m, re.Pattern(), subject, s, e)
					break
				}
			}
		}
	case "binary":
		subjBytes := []byte(subject)
		if m.Condition == "and" {
			all := len(cm.binaries) > 0
			var lastClause *MatchedClause
			for i, needle := range cm.binaries {
				off := bytes.Index(subjBytes, needle)
				if off < 0 {
					all = false
					break
				}
				lastClause = buildClause(channel, m, cm.binaryLabels[i], subject, off, off+len(needle))
			}
			if all {
				rawMatched = true
				clause = lastClause
			}
		} else {
			for i, needle := range cm.binaries {
				if off := bytes.Index(subjBytes, needle); off >= 0 {
					rawMatched = true
					clause = buildClause(channel, m, cm.binaryLabels[i], subject, off, off+len(needle))
					break
				}
			}
		}
	case "glob":
		val := subject
		if m.CaseInsensitive {
			val = strings.ToLower(val)
		}
		all := len(cm.globs) > 0
		matchedIdx := -1
		for i, g := range cm.globs {
			hit := g.Match(val)
			if m.Condition == "or" && hit {
				rawMatched = true
				matchedIdx = i
				break
			}
			if m.Condition == "and" && !hit {
				all = false
				break
			}
			if hit {
				matchedIdx = i
			}
		}
		if m.Condition == "and" && all {
			rawMatched = true
		}
		if rawMatched && matchedIdx >= 0 {
			clause = buildClause(channel, m, m.Glob[matchedIdx], subject, 0, min(len(subject), 128))
		}
	case "status":
		if respIn != nil && cm.statusSet[respIn.StatusCode] {
			rawMatched = true
			clause = &MatchedClause{
				Channel: channel,
				Name:    m.Name,
				Type:    "status",
				Part:    "status",
				Pattern: strconv.Itoa(respIn.StatusCode),
				Snippet: strconv.Itoa(respIn.StatusCode),
			}
		}
	case "size":
		n := len(subject)
		ok := true
		if m.SizeMin != nil && n < *m.SizeMin {
			ok = false
		}
		if m.SizeMax != nil && n > *m.SizeMax {
			ok = false
		}
		if ok {
			rawMatched = true
			clause = &MatchedClause{
				Channel: channel,
				Name:    m.Name,
				Type:    "size",
				Part:    m.Part,
				Pattern: strconv.Itoa(n),
				Snippet: strconv.Itoa(n) + " bytes",
			}
		}
	case "dsl":
		ok := m.Condition == "and"
		matchedExpr := ""
		for _, expr := range m.DSL {
			hit := evalSimpleDSL(expr, subject, reqIn, respIn)
			if m.Condition == "or" && hit {
				ok = true
				matchedExpr = expr
				break
			}
			if m.Condition == "and" {
				if !hit {
					ok = false
					break
				}
				matchedExpr = expr
			}
		}
		if ok {
			rawMatched = true
			clause = &MatchedClause{
				Channel: channel,
				Name:    m.Name,
				Type:    "dsl",
				Part:    m.Part,
				Pattern: matchedExpr,
				Snippet: matchedExpr,
			}
		}
	}

	if m.Negative {
		if rawMatched {
			return false, nil, nil
		}
		return true, &MatchedClause{
			Channel: channel,
			Name:    m.Name,
			Type:    m.Type,
			Part:    m.Part,
			Pattern: "NOT(" + m.Name + ")",
			Snippet: "negative condition satisfied",
		}, nil
	}
	return rawMatched, clause, nil
}

func buildClause(channel string, m MatcherSpec, pattern, subject string, start, end int) *MatchedClause {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(subject) {
		end = len(subject)
	}
	snip := subject[start:end]
	if len(snip) > 256 {
		snip = snip[:256] + "..."
	}
	return &MatchedClause{
		Channel:     channel,
		Name:        m.Name,
		Type:        m.Type,
		Part:        m.Part,
		Pattern:     pattern,
		Snippet:     snip,
		OffsetStart: start,
		OffsetEnd:   end,
	}
}

func reqPartValue(in *RequestInput, part string) string {
	switch part {
	case "", "raw", "request_raw", "all", "request":
		if in.Multipart != nil && in.Multipart.HasVerifiedBinary {
			return in.Method + " " + in.RawURI + " " + in.Proto + "\r\n" + in.HeaderBlock + "\r\n\r\n" + in.Multipart.TextOnlyRaw
		}
		if in.Raw != "" {
			return in.Raw
		}
		return in.RawURI + "\n" + in.HeaderBlock + "\n" + in.Body
	case "ip":
		return in.IP
	case "host":
		return in.Host
	case "method":
		return in.Method
	case "path":
		return in.Path
	case "raw_uri", "request_url":
		if in.RawURI != "" {
			return in.RawURI
		}
		return in.Path
	case "query":
		return in.Query
	case "header", "request_header":
		return in.HeaderBlock
	case "cookie":
		return in.Cookie
	case "user_agent":
		return in.UserAgent
	case "referer":
		return in.Referer
	case "content_type":
		return in.ContentType
	case "body", "request_body":
		return in.Body
	case "query_and_body":
		if in.Query != "" && in.Body != "" {
			return in.Query + "\n" + in.Body
		}
		if in.Query != "" {
			return in.Query
		}
		return in.Body
	case "multipart_filename":
		if in.Multipart != nil {
			return in.Multipart.FilenamesBuf
		}
		return ""
	case "multipart_part_header":
		if in.Multipart != nil {
			return in.Multipart.PartHeadersBuf
		}
		return ""
	case "multipart_field":
		if in.Multipart != nil {
			return in.Multipart.FieldsBuf
		}
		return ""
	case "multipart_file_head":
		if in.Multipart != nil {
			return in.Multipart.FileHeadsBuf
		}
		return ""
	case "multipart_raw":
		if in.Multipart != nil {
			return in.Multipart.CombinedRaw
		}
		return ""
	default:
		return ""
	}
}

func respPartValue(in *ResponseInput, part string) string {
	switch part {
	case "", "body":
		return in.Body
	case "status", "status_code":
		return strconv.Itoa(in.StatusCode)
	case "latency_ms":
		return strconv.Itoa(in.LatencyMS)
	case "header":
		return in.HeaderBlock
	case "raw", "all":
		if in.Raw != "" {
			return in.Raw
		}
		return in.HeaderBlock + "\r\n\r\n" + in.Body
	default:
		return ""
	}
}

func runExtractors(extractors []compiledExtractor, resolve func(string) string, headers http.Header) (map[string]string, error) {
	vars := map[string]string{}
	for _, ex := range extractors {
		switch ex.spec.Type {
		case "regex":
			subj := []byte(resolve(ex.spec.Part))
			for _, re := range ex.regexes {
				val, ok, err := re.FindSubmatch(subj, ex.spec.Group)
				if err != nil {
					return nil, err
				}
				if ok && val != "" {
					if len(val) > 256 {
						val = val[:256]
					}
					vars[ex.spec.Name] = val
					break
				}
			}
		case "kval":
			for _, key := range ex.spec.KVal {
				if headers != nil {
					if v := joinedHeaderValue(headers, key); v != "" {
						vars[ex.spec.Name] = v
						break
					}
				}
			}
		}
	}
	return vars, nil
}

func joinedHeaderValue(headers http.Header, key string) string {
	vals := headers.Values(key)
	if len(vals) == 0 {
		return ""
	}
	if len(vals) == 1 {
		return vals[0]
	}
	if strings.EqualFold(key, "Cookie") {
		return strings.Join(vals, "; ")
	}
	return strings.Join(vals, ", ")
}

// evalSimpleDSL supports Nuclei-style lightweight boolean expressions safely without eval injection:
// e.g. "status_code == 500", "latency_ms >= 4500", "len(body) > 1024", "contains(header, 'X-Debug')".
func evalSimpleDSL(expr, subject string, reqIn *RequestInput, respIn *ResponseInput) bool {
	s := strings.TrimSpace(expr)
	if s == "" {
		return false
	}
	// Handle contains(field, 'literal')
	if strings.HasPrefix(s, "contains(") && strings.HasSuffix(s, ")") {
		inner := s[len("contains(") : len(s)-1]
		left, right, ok := strings.Cut(inner, ",")
		if !ok {
			return false
		}
		target := strings.TrimSpace(left)
		needle := strings.Trim(strings.TrimSpace(right), `"'`)
		if reqIn != nil {
			return strings.Contains(reqPartValue(reqIn, target), needle)
		}
		if respIn != nil {
			return strings.Contains(respPartValue(respIn, target), needle)
		}
		return strings.Contains(subject, needle)
	}
	// Handle binary comparisons: lhs OP rhs
	for _, op := range []string{">=", "<=", "==", "!=", ">", "<"} {
		if lhsRaw, rhsRaw, ok := strings.Cut(s, op); ok {
			lhs := resolveDSLValue(strings.TrimSpace(lhsRaw), subject, reqIn, respIn)
			rhs := strings.Trim(strings.TrimSpace(rhsRaw), `"'`)
			return compareDSLValues(lhs, rhs, op)
		}
	}
	return false
}

func resolveDSLValue(ident, subject string, reqIn *RequestInput, respIn *ResponseInput) string {
	if strings.HasPrefix(ident, "len(") && strings.HasSuffix(ident, ")") {
		part := strings.TrimSpace(ident[len("len(") : len(ident)-1])
		if reqIn != nil {
			return strconv.Itoa(len(reqPartValue(reqIn, part)))
		}
		if respIn != nil {
			return strconv.Itoa(len(respPartValue(respIn, part)))
		}
		return strconv.Itoa(len(subject))
	}
	switch ident {
	case "status_code", "status":
		if respIn != nil {
			return strconv.Itoa(respIn.StatusCode)
		}
	case "latency_ms":
		if respIn != nil {
			return strconv.Itoa(respIn.LatencyMS)
		}
	case "multipart_file_count":
		if reqIn != nil && reqIn.Multipart != nil {
			return strconv.Itoa(reqIn.Multipart.FileCount)
		}
		return "0"
	case "header_count":
		if reqIn != nil && reqIn.Headers != nil {
			return strconv.Itoa(len(reqIn.Headers))
		}
		if respIn != nil && respIn.Headers != nil {
			return strconv.Itoa(len(respIn.Headers))
		}
	}
	if reqIn != nil {
		return reqPartValue(reqIn, ident)
	}
	if respIn != nil {
		return respPartValue(respIn, ident)
	}
	return subject
}

func compareDSLValues(lhs, rhs, op string) bool {
	li, err1 := strconv.ParseInt(lhs, 10, 64)
	ri, err2 := strconv.ParseInt(rhs, 10, 64)
	if err1 == nil && err2 == nil {
		switch op {
		case "==":
			return li == ri
		case "!=":
			return li != ri
		case ">=":
			return li >= ri
		case "<=":
			return li <= ri
		case ">":
			return li > ri
		case "<":
			return li < ri
		}
	}
	switch op {
	case "==":
		return strings.EqualFold(lhs, rhs)
	case "!=":
		return !strings.EqualFold(lhs, rhs)
	default:
		return false
	}
}

func appendUniqueStr(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
