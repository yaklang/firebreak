package policy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/yaklang/firebreak/firetpl"
	sm "github.com/yaklang/yaklang/common/suricata/match"
	sr "github.com/yaklang/yaklang/common/suricata/rule"
)

type Predicate func(Sample) (bool, error)

// CompiledRuleBundle holds single-pass compilation artifacts for a Definition so Edge
// never compiles FireTpl twice or parses Suricata rules three times during Engine.Apply.
type CompiledRuleBundle struct {
	Predicate       Predicate
	FireTpl         *firetpl.CompiledTemplate
	ParsedSuricata  *sr.Rule
	SuricataDetails *EvidenceSuricataDetails
	YakFast         *firetpl.FastPatternSummary
}

func Validate(d Definition) []string {
	_, errors := ValidateAndCompile(d)
	return errors
}

func validateMetadataOnly(d Definition) []string {
	var errors []string
	add := func(ok bool, message string) {
		if !ok {
			errors = append(errors, message)
		}
	}
	add(len(strings.TrimSpace(d.Name)) > 0 && len([]rune(d.Name)) <= 80, "规则名称需要 1–80 个字符")
	add(len(d.Description) <= 4000, "规则说明不能超过 4000 字节")
	add(!strings.ContainsRune(d.Name, 0) && !strings.ContainsRune(d.Description, 0) && !strings.ContainsRune(d.Source, 0), "规则名称、说明和源码不能包含空字符")
	add(d.Priority >= 1 && d.Priority <= 1000, "优先级必须为 1–1000")
	add(slices.Contains([]string{"critical", "high", "medium", "low", "info"}, d.Severity), "风险级别无效")
	add(d.Kind == "standard" || d.Kind == "emergency", "规则类型无效")
	add(d.Kind != "emergency" || d.TTLMinutes >= 1 && d.TTLMinutes <= 1440, "止血规则有效期需要 1–1440 分钟")
	add(len(d.TargetIDs) > 0 && len(d.TargetIDs) <= 256, "至少选择一个目标节点，最多 256 个")
	add(d.Diagnostics.Level == "summary" || d.Diagnostics.Level == "request", "真实执行支持命中摘要或请求片段；暂不支持攻击前后文")
	switch d.Action {
	case "block", "observe", "alert":
	case "sanitize", "ban_ip":
		add(d.Engine == "firetpl", "sanitize / ban_ip 动作仅支持 FireTpl 模板规则")
	case "threshold":
		add(d.Strategy.HitCount >= 1 && d.Strategy.HitCount <= 10000 && d.Strategy.WindowSeconds >= 1 && d.Strategy.WindowSeconds <= 3600 && d.Strategy.BlockSeconds >= 1 && d.Strategy.BlockSeconds <= 86400, "阈值策略参数超出范围")
	case "rate_limit":
		add(d.Strategy.RatePerSecond >= 1 && d.Strategy.RatePerSecond <= 100000, "限速需要每秒 1–100000 次")
	default:
		errors = append(errors, "规则动作无效")
	}
	return errors
}

func ValidateAndCompile(d Definition) (Predicate, []string) {
	errors := validateMetadataOnly(d)
	fn, err := Compile(d)
	if err != nil {
		errors = append(errors, err.Error())
	}
	return fn, errors
}

// ValidateAndCompileBundle validates metadata and compiles Definition in a single pass.
func ValidateAndCompileBundle(d Definition, channels firetpl.ChannelConfig, lazyRegex bool) (CompiledRuleBundle, []string) {
	errors := validateMetadataOnly(d)
	bundle, err := CompileBundle(d, channels, lazyRegex)
	if err != nil {
		errors = append(errors, err.Error())
	}
	return bundle, errors
}

// NormalizeHTTP decodes percent-encoded HTTP request fields into a canonical form.
func NormalizeHTTP(sample Sample) Sample {
	if sample.RawRequest != "" && sample.Method == "" {
		if parsed, err := ParseRawHTTPPacket([]byte(sample.RawRequest)); err == nil {
			ip := sample.IP
			sample = parsed
			sample.IP = ip
		}
	}
	sample.Path = decodeQueryMulti(sample.Path)
	if sample.Query != "" {
		sample.Query = decodeQueryMulti(sample.Query)
	}
	sample.Body = decodeQueryMulti(sample.Body)
	return sample
}

func decodeQueryMulti(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	for i := 0; i < 3; i++ {
		v, err := url.QueryUnescape(s)
		if err != nil || v == s {
			break
		}
		s = v
		if !strings.ContainsAny(s, "%+") {
			break
		}
	}
	return s
}

func hasUpperASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

var (
	suricataTemplateMu  sync.Mutex
	suricataTemplatePkt gopacket.Packet

	wireBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 1024))
		},
	}
)

func suricataTemplatePacket() (gopacket.Packet, error) {
	suricataTemplateMu.Lock()
	defer suricataTemplateMu.Unlock()
	if suricataTemplatePkt != nil {
		return suricataTemplatePkt, nil
	}
	// Reassembly is already complete at this HTTP gateway. A small tuple
	// packet avoids IPv4 length truncation for large bodies and IPv6 peers.
	// Using an RFC 5737 external source and RFC 1918 destination ensures
	// standard ETPro $EXTERNAL_NET -> $HOME_NET/$HTTP_SERVERS rules match.
	flow := &sm.HttpFlow{Src: "192.0.2.1", SrcPort: 34567, Dst: "10.0.0.1", DstPort: 80, Req: []byte("GET / HTTP/1.1\r\nHost: firebreak.invalid\r\n\r\n")}
	packets := flow.ToRequestPacket()
	if len(packets) == 0 {
		return nil, fmt.Errorf("无法构造 HTTP 检测数据")
	}
	suricataTemplatePkt = packets[0]
	return suricataTemplatePkt, nil
}

var yakShape = regexp.MustCompile(`(?s)^\s*match\s*=\s*func\(req\)\s*\{\s*return\s+(.+?)\s*\}\s*$`)
var yakTargetPattern = `(?:req\.(?:ip|host|path|query|method|proto|body|user_agent|cookie|referer|content_type|header_block|raw)|http\.Header\(\s*req\s*,\s*"(?:[^"\\]|\\.)*"\s*\)|http\.RawPacket\(\s*req\s*\))`
var yakTerm = regexp.MustCompile(`^(?:str\.(?:Contains|HasPrefix|HasSuffix|EqualFold|MatchRegex)\(\s*` + yakTargetPattern + `\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)|` + yakTargetPattern + `\s*(?:==|!=)\s*"(?:[^"\\]|\\.)*")`)

// validateYakExpr verifies the Yak rule expression is a bounded boolean
// combination (&&, ||, !, parentheses) of pure string/regex/header predicates
// with no loops, assignments, or side-effecting calls.
func validateYakExpr(expr string) error {
	p := &yakExprParser{src: expr}
	if err := p.parseOr(); err != nil {
		return err
	}
	p.skipSpace()
	if p.pos != len(p.src) {
		return fmt.Errorf("Yak 入口支持字符串/正则/Header/RawPacket 条件及 && / || / ! / () 组合；其他语法未开放")
	}
	if p.terms == 0 {
		return fmt.Errorf("Yak 条件不能为空")
	}
	if p.terms > 32 {
		return fmt.Errorf("Yak 条件超过 32 项")
	}
	return nil
}

type yakExprParser struct {
	src   string
	pos   int
	terms int
	depth int
}

func (p *yakExprParser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *yakExprParser) parseOr() error {
	if err := p.parseAnd(); err != nil {
		return err
	}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.src[p.pos:], "||") {
			p.pos += 2
			if err := p.parseAnd(); err != nil {
				return err
			}
			continue
		}
		return nil
	}
}

func (p *yakExprParser) parseAnd() error {
	if err := p.parseUnary(); err != nil {
		return err
	}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.src[p.pos:], "&&") {
			p.pos += 2
			if err := p.parseUnary(); err != nil {
				return err
			}
			continue
		}
		return nil
	}
}

func (p *yakExprParser) parseUnary() error {
	p.skipSpace()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		return p.parseUnary()
	}
	return p.parsePrimary()
}

func (p *yakExprParser) parsePrimary() error {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return fmt.Errorf("Yak 条件未结束")
	}
	if p.src[p.pos] == '(' {
		p.depth++
		if p.depth > 8 {
			return fmt.Errorf("Yak 括号嵌套过深")
		}
		p.pos++
		if err := p.parseOr(); err != nil {
			return err
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return fmt.Errorf("Yak 缺少右括号")
		}
		p.pos++
		p.depth--
		return nil
	}
	loc := yakTerm.FindStringSubmatchIndex(p.src[p.pos:])
	if loc == nil {
		return fmt.Errorf("Yak 入口支持字符串 Contains / HasPrefix / HasSuffix / EqualFold / MatchRegex、Header / RawPacket、字段比较和 && / || / ! / ()；其他语法未开放")
	}
	matched := p.src[p.pos : p.pos+loc[1]]
	if strings.HasPrefix(matched, "str.MatchRegex(") && loc[2] >= 0 && loc[3] >= 0 {
		pattern := unescapeYakQuoted(p.src[p.pos+loc[2] : p.pos+loc[3]])
		if len(pattern) == 0 || len(pattern) > 1024 {
			return fmt.Errorf("Yak 正则表达式需要 1–1024 字节")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("Yak 正则表达式无效：%w", err)
		}
	}
	p.pos += loc[1]
	p.terms++
	return nil
}

func unescapeYakQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var suricataHeaderShape = regexp.MustCompile(`(?s)^\s*(alert|drop)\s+(http|http1|tcp)\s+([^\s]+)\s+([^\s]+)\s+->\s+([^\s]+)\s+([^\s]+)\s*\((.*)\)\s*$`)

// suricataHTTPRequestOptions lists every Suricata option safe and meaningful for
// single-request HTTP inspection against a reconstructed raw HTTP wire packet.
// Cross-flow stateful actions (flowbits/flowint/xbits/threshold/noalert) and
// response-only buffers remain rejected fail-closed.
var suricataHTTPRequestOptions = map[string]bool{
	// Metadata
	"msg": true, "sid": true, "rev": true, "gid": true,
	"classtype": true, "reference": true, "priority": true, "metadata": true, "target": true,
	// HTTP request sticky buffers (Suricata 5+ dot and legacy underscore spellings)
	"http.uri": true, "http_uri": true,
	"http.uri.raw": true, "http_raw_uri": true,
	"http.method": true, "http_method": true,
	"http.host": true, "http_host": true,
	"http.host.raw": true, "http.raw_host": true, "http_raw_host": true,
	"http.header": true, "http_header": true,
	"http.header.raw": true, "http.raw_header": true, "http_raw_header": true,
	"http.request_header": true, "http_request_header": true,
	"http.header_names": true, "http_header_names": true,
	"http.user_agent": true, "http_user_agent": true,
	"http.cookie": true, "http_cookie": true,
	"http.referer": true, "http_referer": true,
	"http.content_type": true, "http_content_type": true,
	"http.content_len": true, "http_content_len": true,
	"http.accept": true, "http_accept": true,
	"http.accept_enc": true, "http_accept_enc": true,
	"http.accept_lang": true, "http_accept_lang": true,
	"http.connection": true, "http_connection": true,
	"http.protocol": true, "http_protocol": true,
	"http.request_line": true, "http_request_line": true,
	"http.start": true, "http_start": true,
	"http.request_body": true, "http_request_body": true, "http_client_body": true, "http.client_body": true,
	"file_data": true, "file.data": true,
	"file.magic": true, "filemagic": true, "filesize": true,
	// Pattern / content / transform / binary operators supported natively by yaklang
	"content": true, "pcre": true,
	"nocase": true, "depth": true, "offset": true, "startswith": true, "endswith": true,
	"distance": true, "within": true, "isdataat": true, "fast_pattern": true,
	"bsize": true, "dsize": true, "urilen": true, "rawbytes": true, "pkt_data": true,
	"dotprefix": true, "to_lowercase": true, "to_uppercase": true,
	"header_lowercase": true, "url_decode": true,
	"strip_whitespace": true, "strip_pseudo_headers": true,
	"to_sha1": true, "to_sha256": true, "to_md5": true,
	"base64_decode": true, "base64_data": true,
	"byte_test": true, "byte_jump": true, "byte_extract": true, "byte_math": true,
	"app-layer-protocol": true, "app-layer-event": true,
}

func validateSuricataFlowOption(opt string) error {
	_, val, ok := strings.Cut(opt, ":")
	if !ok {
		return fmt.Errorf("Suricata flow 选项缺少值")
	}
	for _, token := range strings.Split(val, ",") {
		switch strings.ToLower(strings.TrimSpace(token)) {
		case "established", "to_server", "from_client", "stateless", "only_stream", "no_stream":
		case "to_client", "from_server":
			return fmt.Errorf("入口规则仅支持请求方向 flow（不支持 %s）", strings.TrimSpace(token))
		default:
			return fmt.Errorf("入口暂不支持 Suricata flow 参数 %s", strings.TrimSpace(token))
		}
	}
	return nil
}

// Compile rejects semantics the HTTP gateway cannot represent. It never silently
// treats an unsupported signature as loaded. All three engines have access to
// headers and faithful raw HTTP wire packet reconstruction.
func Compile(d Definition) (pred Predicate, err error) {
	bundle, err := CompileBundle(d, firetpl.ChannelConfig{}, false)
	if err != nil {
		return nil, err
	}
	return bundle.Predicate, nil
}

// CompileBundle compiles a Definition in a single pass across firetpl, yak (lowered to
// zero-VM minirehs BackendMVS), and suricata (parsed once), returning reusable artifacts.
func CompileBundle(d Definition, channels firetpl.ChannelConfig, lazyRegex bool) (bundle CompiledRuleBundle, err error) {
	defer func() {
		if r := recover(); r != nil {
			bundle = CompiledRuleBundle{}
			err = fmt.Errorf("规则编译异常：%v", r)
		}
	}()
	if len(d.Source) == 0 || len(d.Source) > firetpl.MaxYAMLBytes {
		return bundle, fmt.Errorf("规则源码需要 1–%d 字节", firetpl.MaxYAMLBytes)
	}
	if d.Engine != "firetpl" && len(d.Source) > 16000 {
		return bundle, fmt.Errorf("规则源码需要 1–16000 字节")
	}
	switch d.Engine {
	case "firetpl":
		ct, err := firetpl.CompileYAMLWithOptions(d.Source, channels, firetpl.CompileOptions{LazyRegex: lazyRegex})
		if err != nil {
			return bundle, err
		}
		bundle.FireTpl = ct
		bundle.Predicate = func(s Sample) (bool, error) {
			if ct.Mode != firetpl.ChannelRequestOnly && ct.Mode != firetpl.ChannelDual {
				return false, nil
			}
			in := SampleToFireTplRequest(s, nil)
			res, err := ct.EvalRequest(in)
			return res.Matched, err
		}
		return bundle, nil
	case "yak":
		lowered, err := CompileLoweredYak(d.Source)
		if err != nil {
			return bundle, err
		}
		fp := lowered.FastPattern()
		bundle.YakFast = &fp
		bundle.Predicate = lowered.Eval
		return bundle, nil
	case "suricata":
		shape := suricataHeaderShape.FindStringSubmatch(d.Source)
		if shape == nil {
			return bundle, fmt.Errorf("入口支持单条 alert/drop http/tcp 单向 (->) 签名")
		}
		action, proto, srcNet, optBody := shape[1], shape[2], shape[3], shape[7]
		if action == "drop" && d.Action != "block" {
			return bundle, fmt.Errorf("drop 签名必须选择直接阻断")
		}
		options, err := splitOptions(optBody)
		if err != nil {
			return bundle, err
		}
		patterns := 0
		usesHTTP := proto == "http" || proto == "http1"
		for _, o := range options {
			key, _, _ := strings.Cut(strings.TrimSpace(o), ":")
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "flow" {
				if err := validateSuricataFlowOption(o); err != nil {
					return bundle, err
				}
				continue
			}
			if !suricataHTTPRequestOptions[key] {
				return bundle, fmt.Errorf("入口暂不支持 Suricata 选项 %s", key)
			}
			if strings.HasPrefix(key, "http.") || strings.HasPrefix(key, "http_") || key == "urilen" || key == "file_data" || key == "file.data" || key == "file.magic" || key == "filemagic" {
				usesHTTP = true
			}
			if key == "content" || key == "pcre" {
				patterns++
			}
		}
		if !usesHTTP {
			return bundle, fmt.Errorf("tcp 入口规则必须使用 HTTP 请求缓冲区（如 http.uri / http.header / http.request_body）")
		}
		if patterns < 1 || patterns > 64 {
			return bundle, fmt.Errorf("Suricata 需要 1–64 个 content 或 pcre 条件")
		}
		rules, err := sr.ParseStrictRule(d.Source)
		if err != nil || len(rules) != 1 {
			return bundle, fmt.Errorf("Suricata 原生解析失败：%v", err)
		}
		parsedRule := rules[0]
		matcher, err := sm.CompileStatefulRule(parsedRule)
		if err != nil {
			return bundle, fmt.Errorf("Suricata 原生编译失败：%w", err)
		}
		templatePacket, err := suricataTemplatePacket()
		if err != nil {
			return bundle, err
		}
		needsClientIP := !strings.EqualFold(srcNet, "any")
		matcherPool := sync.Pool{
			New: func() any {
				return matcher.Clone()
			},
		}
		bundle.ParsedSuricata = parsedRule
		bundle.SuricataDetails = extractSuricataDetailsFromRule(parsedRule)
		bundle.Predicate = func(s Sample) (matched bool, evalErr error) {
			buf := wireBufPool.Get().(*bytes.Buffer)
			buf.Reset()
			defer func() {
				if buf.Cap() <= 64<<10 {
					wireBufPool.Put(buf)
				}
			}()
			if err := WriteRawHTTPPacket(buf, s); err != nil {
				return false, err
			}
			pkt := templatePacket
			if needsClientIP && s.IP != "" {
				var pktErr error
				pkt, pktErr = buildSuricataFlowPacket(s.IP)
				if pktErr != nil {
					return false, pktErr
				}
			}
			clone := matcherPool.Get().(*sm.Matcher)
			panicked := false
			defer func() {
				if r := recover(); r != nil {
					panicked = true
					matched = false
					evalErr = fmt.Errorf("Suricata 匹配异常：%v", r)
				}
				if !panicked && evalErr == nil {
					clone.Reset()
					matcherPool.Put(clone)
				}
			}()
			matched, evalErr = clone.MatchStream(pkt, buf.Bytes())
			return matched, evalErr
		}
		return bundle, nil
	default:
		return bundle, fmt.Errorf("未知的规则引擎")
	}
}

func splitOptions(s string) ([]string, error) {
	var out []string
	quoted, escaped := false, false
	start := 0
	for i, c := range s {
		if escaped {
			escaped = false
			continue
		}
		if quoted && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		if c == ';' && !quoted {
			if v := strings.TrimSpace(s[start:i]); v != "" {
				out = append(out, v)
			}
			start = i + 1
		}
	}
	if quoted || strings.TrimSpace(s[start:]) != "" {
		return nil, fmt.Errorf("Suricata 选项未结束")
	}
	return out, nil
}

// CompileFireTpl validates and compiles a FireTpl YAML definition with the supplied
// global channel switches applied.
func CompileFireTpl(d Definition, channels firetpl.ChannelConfig) (*firetpl.CompiledTemplate, error) {
	if d.Engine != "firetpl" {
		return nil, fmt.Errorf("not a firetpl definition: %s", d.Engine)
	}
	return firetpl.CompileYAML(d.Source, channels)
}

// SampleToFireTplRequest adapts FireBreak's normalized HTTP Sample (plus optional
// streaming multipart parse result) into firetpl.RequestInput.
func SampleToFireTplRequest(s Sample, mp *firetpl.MultipartView) *firetpl.RequestInput {
	if s.RawRequest != "" && s.Method == "" {
		if parsed, err := ParseRawHTTPPacket([]byte(s.RawRequest)); err == nil {
			ip := s.IP
			s = parsed
			if ip != "" {
				s.IP = ip
			}
		}
	}
	headers := make(http.Header, len(s.Headers))
	for k, vals := range s.Headers {
		for _, v := range vals {
			headers.Add(k, v)
		}
	}
	if mp == nil && s.Body != "" {
		if isMP, _ := firetpl.IsMultipartRequest(s.ContentType(), []byte(s.Body)); isMP {
			mp = firetpl.InspectMultipart(s.ContentType(), []byte(s.Body), firetpl.DefaultMaxRequestPeek)
		}
	}
	rawStr := s.RawRequest
	if rawStr == "" {
		if rawBytes, err := s.RawHTTPPacket(); err == nil {
			rawStr = string(rawBytes)
		}
	}
	pathOnly := s.Path
	if qIdx := strings.IndexByte(pathOnly, '?'); qIdx >= 0 {
		pathOnly = pathOnly[:qIdx]
	}
	return &firetpl.RequestInput{
		IP:          s.IP,
		Host:        s.Host,
		Method:      s.Method,
		Path:        pathOnly,
		RawURI:      s.effectiveRequestTarget(),
		Query:       s.QueryString(),
		Proto:       s.effectiveProto(),
		UserAgent:   s.UserAgent(),
		Cookie:      s.Cookie(),
		Referer:     s.Referer(),
		ContentType: s.ContentType(),
		HeaderBlock: s.HeaderBlock(),
		Headers:     headers,
		Body:        s.Body,
		Raw:         rawStr,
		Multipart:   mp,
	}
}

// ExtractSuricataEvidenceDetails extracts human-readable rule metadata and fast_pattern
// info from a Suricata rule source so HTTP matches emit uniform fb-evidence/v1 forensics.
func ExtractSuricataEvidenceDetails(source string) *EvidenceSuricataDetails {
	parsed, err := sr.ParseStrictRule(source)
	if err != nil || len(parsed) != 1 {
		return nil
	}
	return extractSuricataDetailsFromRule(parsed[0])
}

func extractSuricataDetailsFromRule(r *sr.Rule) *EvidenceSuricataDetails {
	if r == nil {
		return nil
	}
	det := &EvidenceSuricataDetails{
		SID:       r.Sid,
		Rev:       r.Rev,
		GID:       r.Gid,
		Msg:       r.Message,
		ClassType: r.ClassType,
	}
	if r.ContentRuleConfig != nil {
		for _, cr := range r.ContentRuleConfig.ContentRules {
			if len(cr.Content) == 0 {
				continue
			}
			if cr.FastPattern || det.FastPattern == "" {
				det.FastPattern = string(cr.Content)
				det.MatchedBuffer = fmt.Sprintf("modifier(%d)", cr.Modifier)
				if cr.FastPattern {
					break
				}
			}
		}
	}
	return det
}
