package policy

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"

	"github.com/yaklang/firebreak/firetpl"
	"github.com/yaklang/minirehs"
)

type yakTargetKind uint8

const (
	yakTargetIP yakTargetKind = iota
	yakTargetHost
	yakTargetPath
	yakTargetQuery
	yakTargetMethod
	yakTargetProto
	yakTargetBody
	yakTargetUserAgent
	yakTargetCookie
	yakTargetReferer
	yakTargetContentType
	yakTargetHeaderBlock
	yakTargetRaw
	yakTargetHeaderNamed
)

type yakOpKind uint8

const (
	yakOpOr yakOpKind = iota
	yakOpAnd
	yakOpNot
	yakOpContains
	yakOpHasPrefix
	yakOpHasSuffix
	yakOpEqualFold
	yakOpMatchRegex
	yakOpEq
	yakOpNeq
)

type yakASTNode struct {
	op       yakOpKind
	left     *yakASTNode
	right    *yakASTNode
	target   yakTargetKind
	hdrName  string
	arg      string
	regexPID minirehs.PatternID
}

// LoweredYakRule is an immutable, zero-VM compiled Yak boolean rule backed by
// standalone github.com/yaklang/minirehs BackendMVS and native Go string predicates.
// It eliminates per-request ANTLR4 VM calls, 200ms timer allocations, and unbounded yakRegexCache growth.
type LoweredYakRule struct {
	root        *yakASTNode
	needsRaw    bool
	regexDB     minirehs.Database
	scratchPool *firetpl.ScratchPool
	fastSummary firetpl.FastPatternSummary
}

func (r *LoweredYakRule) Close() {
	if r == nil {
		return
	}
	runtime.SetFinalizer(r, nil)
	if r.scratchPool != nil {
		r.scratchPool.Close()
		r.scratchPool = nil
	}
	if r.regexDB != nil {
		_ = r.regexDB.Close()
		r.regexDB = nil
	}
}

func (r *LoweredYakRule) FastPattern() firetpl.FastPatternSummary {
	if r == nil {
		return firetpl.FastPatternSummary{Mode: "always_eval", AlwaysEval: true}
	}
	return r.fastSummary
}

func (r *LoweredYakRule) Eval(s Sample) (bool, error) {
	if r == nil || r.root == nil {
		return false, nil
	}
	rawStr := ""
	if r.needsRaw {
		if s.RawRequest != "" {
			rawStr = s.RawRequest
		} else {
			rawBytes, err := s.RawHTTPPacket()
			if err != nil {
				return false, err
			}
			rawStr = string(rawBytes)
		}
	}
	return r.evalNode(r.root, s, rawStr), nil
}

func (r *LoweredYakRule) evalNode(n *yakASTNode, s Sample, rawStr string) bool {
	if n == nil {
		return false
	}
	switch n.op {
	case yakOpOr:
		return r.evalNode(n.left, s, rawStr) || r.evalNode(n.right, s, rawStr)
	case yakOpAnd:
		return r.evalNode(n.left, s, rawStr) && r.evalNode(n.right, s, rawStr)
	case yakOpNot:
		return !r.evalNode(n.left, s, rawStr)
	}
	val := extractYakTargetValue(n.target, n.hdrName, s, rawStr)
	switch n.op {
	case yakOpContains:
		return strings.Contains(val, n.arg)
	case yakOpHasPrefix:
		return strings.HasPrefix(val, n.arg)
	case yakOpHasSuffix:
		return strings.HasSuffix(val, n.arg)
	case yakOpEqualFold:
		return strings.EqualFold(val, n.arg)
	case yakOpEq:
		return val == n.arg
	case yakOpNeq:
		return val != n.arg
	case yakOpMatchRegex:
		return r.matchRegexID(n.regexPID, val)
	default:
		return false
	}
}

func (r *LoweredYakRule) matchRegexID(pid minirehs.PatternID, text string) bool {
	if r.regexDB == nil {
		return false
	}
	var sc minirehs.Scratch
	if r.scratchPool != nil {
		sc, _ = r.scratchPool.Get()
	}
	if sc == nil {
		var err error
		sc, err = r.regexDB.NewScratch()
		if err != nil || sc == nil {
			return false
		}
	}
	defer func() {
		if r.scratchPool != nil {
			r.scratchPool.Put(sc)
		} else {
			_ = sc.Close()
		}
	}()

	matched := false
	_ = r.regexDB.Scan([]byte(text), sc, func(m minirehs.Match) bool {
		if m.ID == pid {
			matched = true
			return false
		}
		return true
	})
	return matched
}

func extractYakTargetValue(t yakTargetKind, hdrName string, s Sample, rawStr string) string {
	switch t {
	case yakTargetIP:
		return s.IP
	case yakTargetHost:
		return s.Host
	case yakTargetPath:
		return s.Path
	case yakTargetQuery:
		return s.QueryString()
	case yakTargetMethod:
		return s.Method
	case yakTargetProto:
		return s.effectiveProto()
	case yakTargetBody:
		return s.Body
	case yakTargetUserAgent:
		return s.UserAgent()
	case yakTargetCookie:
		return s.Cookie()
	case yakTargetReferer:
		return s.Referer()
	case yakTargetContentType:
		return s.ContentType()
	case yakTargetHeaderBlock:
		return s.HeaderBlock()
	case yakTargetRaw:
		return rawStr
	case yakTargetHeaderNamed:
		return s.Header(hdrName)
	default:
		return ""
	}
}

var (
	yakCallTermRe = regexp.MustCompile(`^str\.(Contains|HasPrefix|HasSuffix|EqualFold|MatchRegex)\(\s*(` + yakTargetPattern + `)\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)`)
	yakCmpTermRe  = regexp.MustCompile(`^(` + yakTargetPattern + `)\s*(==|!=)\s*"((?:[^"\\]|\\.)*)"`)
	yakHdrCallRe  = regexp.MustCompile(`^http\.Header\(\s*req\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)$`)
)

type yakLowerCompiler struct {
	src      string
	pos      int
	terms    int
	depth    int
	needsRaw bool
	patterns []minirehs.Pattern
}

// CompileLoweredYak validates and compiles a Yak match = func(req) { return ... } rule
// into a zero-VM LoweredYakRule backed by standalone minirehs BackendMVS.
func CompileLoweredYak(source string) (*LoweredYakRule, error) {
	shape := yakShape.FindStringSubmatch(source)
	if shape == nil {
		return nil, fmt.Errorf("Yak 需要 match = func(req) { return ... }")
	}
	expr := shape[1]
	c := &yakLowerCompiler{src: expr}
	root, err := c.parseOr()
	if err != nil {
		return nil, err
	}
	c.skipSpace()
	if c.pos != len(c.src) {
		return nil, fmt.Errorf("Yak 入口支持字符串/正则/Header/RawPacket 条件及 && / || / ! / () 组合；其他语法未开放")
	}
	if c.terms == 0 {
		return nil, fmt.Errorf("Yak 条件不能为空")
	}
	if c.terms > 32 {
		return nil, fmt.Errorf("Yak 条件超过 32 项")
	}

	out := &LoweredYakRule{
		root:     root,
		needsRaw: c.needsRaw,
	}
	if len(c.patterns) > 0 {
		db, err := minirehs.Compile(
			c.patterns,
			minirehs.WithBackend(minirehs.BackendMVS),
			minirehs.WithReportLocation(false),
			minirehs.WithMinLiteralLen(2),
		)
		if err != nil {
			return nil, fmt.Errorf("Yak 正则编译失败：%w", err)
		}
		out.regexDB = db
		out.scratchPool = firetpl.NewScratchPool(db)
		runtime.SetFinalizer(out, (*LoweredYakRule).Close)
	}
	out.fastSummary = deriveYakFastPattern(root)
	return out, nil
}

func (c *yakLowerCompiler) skipSpace() {
	for c.pos < len(c.src) {
		switch c.src[c.pos] {
		case ' ', '\t', '\r', '\n':
			c.pos++
		default:
			return
		}
	}
}

func (c *yakLowerCompiler) parseOr() (*yakASTNode, error) {
	left, err := c.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		c.skipSpace()
		if strings.HasPrefix(c.src[c.pos:], "||") {
			c.pos += 2
			right, err := c.parseAnd()
			if err != nil {
				return nil, err
			}
			left = &yakASTNode{op: yakOpOr, left: left, right: right}
			continue
		}
		return left, nil
	}
}

func (c *yakLowerCompiler) parseAnd() (*yakASTNode, error) {
	left, err := c.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		c.skipSpace()
		if strings.HasPrefix(c.src[c.pos:], "&&") {
			c.pos += 2
			right, err := c.parseUnary()
			if err != nil {
				return nil, err
			}
			left = &yakASTNode{op: yakOpAnd, left: left, right: right}
			continue
		}
		return left, nil
	}
}

func (c *yakLowerCompiler) parseUnary() (*yakASTNode, error) {
	c.skipSpace()
	if c.pos < len(c.src) && c.src[c.pos] == '!' {
		c.pos++
		inner, err := c.parseUnary()
		if err != nil {
			return nil, err
		}
		return &yakASTNode{op: yakOpNot, left: inner}, nil
	}
	return c.parsePrimary()
}

func (c *yakLowerCompiler) parsePrimary() (*yakASTNode, error) {
	c.skipSpace()
	if c.pos >= len(c.src) {
		return nil, fmt.Errorf("Yak 条件未结束")
	}
	if c.src[c.pos] == '(' {
		c.depth++
		if c.depth > 8 {
			return nil, fmt.Errorf("Yak 括号嵌套过深")
		}
		c.pos++
		inner, err := c.parseOr()
		if err != nil {
			return nil, err
		}
		c.skipSpace()
		if c.pos >= len(c.src) || c.src[c.pos] != ')' {
			return nil, fmt.Errorf("Yak 缺少右括号")
		}
		c.pos++
		c.depth--
		return inner, nil
	}

	rem := c.src[c.pos:]
	if m := yakCallTermRe.FindStringSubmatchIndex(rem); m != nil {
		fnName := rem[m[2]:m[3]]
		targetRaw := rem[m[4]:m[5]]
		arg := unescapeYakQuoted(rem[m[6]:m[7]])
		tKind, hdrName, isRaw, err := parseYakTarget(targetRaw)
		if err != nil {
			return nil, err
		}
		if isRaw {
			c.needsRaw = true
		}
		node := &yakASTNode{target: tKind, hdrName: hdrName, arg: arg}
		switch fnName {
		case "Contains":
			node.op = yakOpContains
		case "HasPrefix":
			node.op = yakOpHasPrefix
		case "HasSuffix":
			node.op = yakOpHasSuffix
		case "EqualFold":
			node.op = yakOpEqualFold
		case "MatchRegex":
			if len(arg) == 0 || len(arg) > 1024 {
				return nil, fmt.Errorf("Yak 正则表达式需要 1–1024 字节")
			}
			if _, err := regexp.Compile(arg); err != nil {
				return nil, fmt.Errorf("Yak 正则表达式无效：%w", err)
			}
			pid := minirehs.PatternID(len(c.patterns))
			c.patterns = append(c.patterns, minirehs.Pattern{
				ID:    pid,
				Expr:  firetpl.NormalizeRegexForMVS(arg, false),
				Flags: minirehs.FlagDotAll,
			})
			node.op = yakOpMatchRegex
			node.regexPID = pid
		}
		c.pos += m[1]
		c.terms++
		return node, nil
	}

	if m := yakCmpTermRe.FindStringSubmatchIndex(rem); m != nil {
		targetRaw := rem[m[2]:m[3]]
		opStr := rem[m[4]:m[5]]
		arg := unescapeYakQuoted(rem[m[6]:m[7]])
		tKind, hdrName, isRaw, err := parseYakTarget(targetRaw)
		if err != nil {
			return nil, err
		}
		if isRaw {
			c.needsRaw = true
		}
		op := yakOpEq
		if opStr == "!=" {
			op = yakOpNeq
		}
		c.pos += m[1]
		c.terms++
		return &yakASTNode{op: op, target: tKind, hdrName: hdrName, arg: arg}, nil
	}

	return nil, fmt.Errorf("Yak 入口支持字符串 Contains / HasPrefix / HasSuffix / EqualFold / MatchRegex、Header / RawPacket、字段比较和 && / || / ! / ()；其他语法未开放")
}

func parseYakTarget(raw string) (yakTargetKind, string, bool, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "http.RawPacket(") {
		return yakTargetRaw, "", true, nil
	}
	if m := yakHdrCallRe.FindStringSubmatch(raw); m != nil {
		return yakTargetHeaderNamed, strings.TrimSpace(unescapeYakQuoted(m[1])), false, nil
	}
	switch raw {
	case "req.ip":
		return yakTargetIP, "", false, nil
	case "req.host":
		return yakTargetHost, "", false, nil
	case "req.path":
		return yakTargetPath, "", false, nil
	case "req.query":
		return yakTargetQuery, "", false, nil
	case "req.method":
		return yakTargetMethod, "", false, nil
	case "req.proto":
		return yakTargetProto, "", false, nil
	case "req.body":
		return yakTargetBody, "", false, nil
	case "req.user_agent":
		return yakTargetUserAgent, "", false, nil
	case "req.cookie":
		return yakTargetCookie, "", false, nil
	case "req.referer":
		return yakTargetReferer, "", false, nil
	case "req.content_type":
		return yakTargetContentType, "", false, nil
	case "req.header_block":
		return yakTargetHeaderBlock, "", false, nil
	case "req.raw":
		return yakTargetRaw, "", true, nil
	default:
		return 0, "", false, fmt.Errorf("不支持的 Yak 请求字段：%s", raw)
	}
}

// deriveYakFastPattern extracts a sound Zero-FN BackendMVS fast_pattern summary from a Yak AST
// so Yak rules participate in centralized minirehs prefiltering instead of alwaysEval.
func deriveYakFastPattern(n *yakASTNode) firetpl.FastPatternSummary {
	sum, ok := extractYakNodeFast(n)
	if !ok || (len(sum.Literals) == 0 && len(sum.Regexes) == 0) || len(sum.Literals)+len(sum.Regexes) > firetpl.MaxFastPatternsPerRule {
		return firetpl.FastPatternSummary{Mode: "always_eval", AlwaysEval: true}
	}
	sum.Mode = "auto"
	return sum
}

func extractYakNodeFast(n *yakASTNode) (firetpl.FastPatternSummary, bool) {
	if n == nil || n.op == yakOpNot || n.op == yakOpNeq {
		return firetpl.FastPatternSummary{}, false
	}
	switch n.op {
	case yakOpAnd:
		l, lok := extractYakNodeFast(n.left)
		r, rok := extractYakNodeFast(n.right)
		if lok && rok {
			if len(l.Literals) > 0 && len(r.Literals) > 0 && len(r.Literals[0]) > len(l.Literals[0]) {
				return r, true
			}
			return l, true
		}
		if lok {
			return l, true
		}
		return r, rok
	case yakOpOr:
		l, lok := extractYakNodeFast(n.left)
		r, rok := extractYakNodeFast(n.right)
		if !lok || !rok {
			return firetpl.FastPatternSummary{}, false
		}
		return firetpl.FastPatternSummary{
			Literals: append(append([]string(nil), l.Literals...), r.Literals...),
			Regexes:  append(append([]string(nil), l.Regexes...), r.Regexes...),
		}, true
	}
	// req.ip is stripped from rawWire (X-Firebreak-Real-IP removed), so never prefilter on IP!
	if n.target == yakTargetIP {
		return firetpl.FastPatternSummary{}, false
	}
	switch n.op {
	case yakOpContains, yakOpHasPrefix, yakOpHasSuffix, yakOpEqualFold, yakOpEq:
		if len(n.arg) >= 2 {
			return firetpl.FastPatternSummary{Literals: []string{n.arg}}, true
		}
	case yakOpMatchRegex:
		if len(n.arg) >= 2 {
			return firetpl.FastPatternSummary{Regexes: []string{n.arg}}, true
		}
	}
	return firetpl.FastPatternSummary{}, false
}
