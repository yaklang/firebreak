package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/minirehs"
	"github.com/yaklang/secvec"
	sr "github.com/yaklang/yaklang/common/suricata/rule"
)

var (
	configSmugglingOnce      sync.Once
	configSmugglingDB        minirehs.Database
	configSmugglingPool      *firetpl.ScratchPool
	firetplMetaSmugglingOnce sync.Once
	firetplMetaSmugglingDB   minirehs.Database
	firetplMetaSmugglingPool *firetpl.ScratchPool
)

func compileVetoMinirehsDB(exprs []string) (minirehs.Database, *firetpl.ScratchPool) {
	pats := make([]minirehs.Pattern, 0, len(exprs))
	for i, ex := range exprs {
		pats = append(pats, minirehs.Pattern{
			ID:   minirehs.PatternID(i + 1),
			Expr: ex,
		})
	}
	db, err := minirehs.Compile(
		pats,
		minirehs.WithBackend(minirehs.BackendMVS),
		minirehs.WithReportLocation(false),
		minirehs.WithMinLiteralLen(2),
	)
	if err != nil || db == nil {
		return nil, nil
	}
	return db, firetpl.NewScratchPool(db)
}

func scanVetoMinirehsDB(db minirehs.Database, pool *firetpl.ScratchPool, raw []byte) bool {
	if db == nil || pool == nil {
		return true // fail-safe: do not suppress if veto DB failed to compile
	}
	sc, err := pool.Get()
	if err != nil || sc == nil {
		return true
	}
	defer pool.Put(sc)

	vetoed := false
	_ = db.Scan(raw, sc, func(_ minirehs.Match) bool {
		vetoed = true
		return false
	})
	return vetoed
}

// initConfigSmugglingVetoDB compiles a single-pass standalone minirehs BackendMVS database
// (16-bucket Fat Teddy SIMD + C99 Glushkov bit-parallel NFA) that vetoes benign config
// arbitration whenever any real exploit primitive is smuggled inside a configuration document.
func initConfigSmugglingVetoDB() {
	configSmugglingOnce.Do(func() {
		configSmugglingDB, configSmugglingPool = compileVetoMinirehsDB([]string{
			// SQLi DML / stacked queries / time-blind primitives
			`(?i)\b(?:union\s+(?:all\s+)?select|drop\s+table|insert\s+into|delete\s+from|xp_cmdshell|information_schema|pg_sleep|waitfor\s+delay|benchmark\s*\()`,
			`(?i)'\s*(?:or|and)\s+['0-9]+\s*=`,
			// OS Command Injection / subshell substitution
			`\$\([^)\r\n]{2,160}\)`,
			`(?i)(?:;|&&|\|\|)\s*(?:cat|curl|wget|bash|sh|nc|ncat|python|perl|php|whoami|id|chmod|chown)\b`,
			"`(?:cat|curl|wget|bash|sh|whoami|id)\\b[^`\\r\\n]*`",
			// JNDI / SSRF Cloud Metadata & dangerous schemes / Dot-dot path traversal
			`(?i)\$\{(?:jndi|lower|upper|env|sys):`,
			`(?i)(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|gopher://|dict://|file:///etc/passwd|file:///etc/shadow)`,
			`(?:\.\.[/\\]){2,}`,
			// XSS / SSTI sandbox-escape reflection gadgets / XXE / PHP WebShell tags / Serialized gadget magic Base64
			`(?i)<script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|toggle)\s*=`,
			`(?i)(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|getruntime\s*\(|processbuilder|java\.lang\.runtime|freemarker\.template|registerundefinedfiltercallback|_self\.env|\bT\s*\(\s*java\.)`,
			`(?i)<!entity\s+\w+\s+system\b|<\?php\b`,
			`\b(?:rO0ABX[A-Za-z0-9+/]{4}|gASV[A-Za-z0-9+/]{8})`,
		})
	})
}

func configHasSmuggledExploit(raw []byte) bool {
	initConfigSmugglingVetoDB()
	return scanVetoMinirehsDB(configSmugglingDB, configSmugglingPool, raw)
}

// firetplMetaHasSmuggledExploit checks FireTpl rule metadata fields for active quote/statement-breakout
// smuggling while allowing descriptive vulnerability terms (e.g. "UNION SELECT", "<script> 标签") in rule prose.
func firetplMetaHasSmuggledExploit(raw []byte) bool {
	firetplMetaSmugglingOnce.Do(func() {
		firetplMetaSmugglingDB, firetplMetaSmugglingPool = compileVetoMinirehsDB([]string{
			`(?i)[';]\s*(?:union\s+(?:all\s+)?select|drop\s+table|insert\s+into|delete\s+from|select\b[^\r\n]{1,80}\bfrom\b)`,
			`(?i)'\s*(?:or|and)\s+['0-9]+\s*=`,
			`\$\([^)\r\n]{2,160}\)`,
			`(?i)(?:;|&&|\|\|)\s*(?:cat|curl|wget|bash|sh|nc|ncat|python|perl|php|whoami|id)\b`,
			`(?i)\$\{(?:jndi|lower|upper|env|sys):`,
			`(?i)<script\b[^>]*>[^<\r\n]*</script>|\bon(?:error|load|mouseover|focus|toggle)\s*=\s*[A-Za-z0-9_'"(]`,
			`(?i)(?:__class__|__mro__|__subclasses__|__globals__|__builtins__)`,
		})
	})
	return scanVetoMinirehsDB(firetplMetaSmugglingDB, firetplMetaSmugglingPool, raw)
}

func extractLeadingCommentLines(trim []byte) string {
	var b strings.Builder
	for _, rawLine := range bytes.Split(trim, []byte{'\n'}) {
		ln := strings.TrimSpace(string(rawLine))
		if strings.HasPrefix(ln, "#") {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// arbitrateAuthenticRuleOrConfigDoc combines strict WAF rule grammar parsing (FireTpl YAML / Suricata)
// and multi-line DevOps config grammar validation + single-pass minirehs BackendMVS smuggling veto
// BEFORE mutating EdgeGuard per-IP WindowScore.
func arbitrateAuthenticRuleOrConfigDoc(raw []byte) (benignClass string, ok bool) {
	trim := bytes.TrimSpace(raw)
	if len(trim) < 48 || len(trim) > 128<<10 {
		return "", false
	}

	// 1. Authentic FireTpl WAF rule YAML (strict schema validation with KnownFields, zero PCRE2 compile)
	if bytes.Contains(trim, []byte("firebreak-tpl/")) && bytes.Contains(trim, []byte("mitigation:")) {
		if ct, err := firetpl.CompileYAMLWithOptions(string(trim), firetpl.ChannelConfig{}, firetpl.CompileOptions{LazyRegex: true}); err == nil && ct != nil && ct.Template != nil {
			var metaBuf strings.Builder
			metaBuf.WriteString(ct.Template.ID)
			metaBuf.WriteByte('\n')
			metaBuf.WriteString(ct.Template.Meta.Name)
			metaBuf.WriteByte('\n')
			metaBuf.WriteString(ct.Template.Meta.Description)
			metaBuf.WriteByte('\n')
			metaBuf.WriteString(ct.Template.Meta.Author)
			metaBuf.WriteByte('\n')
			metaBuf.WriteString(ct.Template.Mitigation.ResponseBody)
			for _, tag := range ct.Template.Meta.Tags {
				metaBuf.WriteByte('\n')
				metaBuf.WriteString(tag)
			}
			for hk, hv := range ct.Template.Mitigation.ResponseHeaders {
				metaBuf.WriteByte('\n')
				metaBuf.WriteString(hk)
				metaBuf.WriteByte(':')
				metaBuf.WriteString(hv)
			}
			if comments := extractLeadingCommentLines(trim); comments != "" {
				metaBuf.WriteByte('\n')
				metaBuf.WriteString(comments)
			}
			if !firetplMetaHasSmuggledExploit([]byte(metaBuf.String())) {
				return secvec.ClassBenignRegexRule, true
			}
		}
	}

	// 2. Authentic Suricata IPS rule set (strict parser validation across every rule line + comment/msg veto)
	if looksLikeSuricataRuleSet(trim) {
		if parsed, err := sr.ParseStrictRule(string(trim)); err == nil && len(parsed) > 0 {
			var suriMeta strings.Builder
			suriMeta.WriteString(extractLeadingCommentLines(trim))
			for _, r := range parsed {
				if r != nil && r.Message != "" {
					suriMeta.WriteString(r.Message)
					suriMeta.WriteByte('\n')
				}
			}
			if suriMeta.Len() == 0 || !firetplMetaHasSmuggledExploit([]byte(suriMeta.String())) {
				return secvec.ClassBenignRegexRule, true
			}
		}
	}

	// 3. Multi-line DevOps / Reverse-Proxy configuration (Nginx, Envoy YAML, Traefik TOML, Apache)
	if !hasByteNewline(trim) {
		return "", false
	}
	if isStructuredServerConfigGrammar(trim) && !configHasSmuggledExploit(trim) {
		return secvec.ClassBenignConfigLog, true
	}
	return "", false
}

func looksLikeSuricataRuleSet(trim []byte) bool {
	for _, rawLine := range bytes.Split(trim, []byte{'\n'}) {
		ln := strings.TrimSpace(string(rawLine))
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if !(strings.HasPrefix(ln, "alert ") || strings.HasPrefix(ln, "drop ") || strings.HasPrefix(ln, "pass ") || strings.HasPrefix(ln, "reject ")) {
			return false
		}
		if !strings.Contains(ln, "sid:") || !strings.HasSuffix(ln, ")") {
			return false
		}
	}
	return true
}

func isStructuredServerConfigGrammar(trim []byte) bool {
	lines := bytes.Split(trim, []byte{'\n'})
	activeLines := 0
	validLines := 0
	configAnchors := 0
	inPEMBlock := false
	prevContinued := false

	for _, rawLine := range lines {
		ln := strings.TrimSpace(string(rawLine))
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
			continue
		}
		activeLines++
		hasTrailingBackslash := strings.HasSuffix(ln, `\`)
		if isPEMBeginInLine(ln) {
			inPEMBlock = !isPEMEndInLine(ln)
			validLines++
			prevContinued = false
			continue
		}
		if inPEMBlock {
			if isPEMEndInLine(ln) {
				inPEMBlock = false
				validLines++
				continue
			}
			if isPEMBase64Line(ln) {
				validLines++
				continue
			}
			inPEMBlock = false
		}
		if prevContinued {
			validLines++
			prevContinued = hasTrailingBackslash
			continue
		}
		if classifyConfigDirectiveLine(ln, &configAnchors) {
			validLines++
		}
		prevContinued = hasTrailingBackslash
	}
	if activeLines < 3 || configAnchors < 3 || inPEMBlock {
		return false
	}
	return validLines*100 >= activeLines*85
}

func isPEMBeginInLine(ln string) bool {
	for _, label := range []string{"CERTIFICATE", "TRUSTED CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if strings.Contains(ln, "-----BEGIN "+label+"-----") {
			return true
		}
	}
	return false
}

func isPEMEndInLine(ln string) bool {
	for _, label := range []string{"CERTIFICATE", "TRUSTED CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if strings.Contains(ln, "-----END "+label+"-----") {
			return true
		}
	}
	return false
}

func isPEMBase64Line(ln string) bool {
	ln = strings.Trim(ln, `"'`)
	if len(ln) == 0 || len(ln) > 84 {
		return false
	}
	for i := 0; i < len(ln); i++ {
		c := ln[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	return true
}

// isPlainBasenameNoPathTraversal reports whether raw is a short plain filename identifier
// (such as "nginx.conf" or "envoy.yaml") containing zero path separators, "..", URI schemes, or encodings.
func isPlainBasenameNoPathTraversal(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 64 || bytes.Contains(raw, []byte("..")) {
		return false
	}
	hasDot := false
	for _, c := range raw {
		if c == '.' {
			hasDot = true
			continue
		}
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return hasDot
}

func classifyConfigDirectiveLine(ln string, anchors *int) bool {
	// Closing brace / bracket / standalone block brace
	if ln == "}" || ln == "};" || ln == "}," || ln == "]" || ln == "]," || ln == "{" || ln == `"""` || ln == `'''` {
		*anchors++
		return true
	}
	// Go text/template / Helm / Dockerize control line inside multi-directive config (does NOT increment anchors)
	if strings.HasPrefix(ln, "{{") && strings.HasSuffix(ln, "}}") {
		return true
	}
	// TOML section header: [section] or [[array.of.tables]]
	if strings.HasPrefix(ln, "[") && (strings.HasSuffix(ln, "]") || strings.Contains(ln, "] #")) {
		*anchors++
		return true
	}
	// Apache XML-style block tag: <VirtualHost *:80>, </VirtualHost>, <Directory "/var/www">
	if strings.HasPrefix(ln, "<") && strings.HasSuffix(ln, ">") {
		inner := strings.TrimPrefix(strings.TrimSuffix(ln, ">"), "<")
		inner = strings.TrimPrefix(inner, "/")
		lowInner := strings.ToLower(inner)
		if len(inner) > 0 && isIdentStart(inner[0]) && !strings.HasPrefix(lowInner, "script") && !strings.HasPrefix(lowInner, "svg") && !strings.HasPrefix(lowInner, "img") && !strings.HasPrefix(lowInner, "iframe") {
			*anchors++
			return true
		}
	}
	// Nginx block opener: "http {", "server {", "location ~ ^/api/ {"
	if strings.HasSuffix(ln, "{") {
		head := strings.TrimSpace(strings.TrimSuffix(ln, "{"))
		if len(head) > 0 && isIdentStart(head[0]) {
			*anchors++
			return true
		}
	}
	// Nginx semicolon-terminated directive ("listen 80;", "least_conn;", "'' close;")
	if strings.HasSuffix(ln, ";") || strings.Contains(ln, "; #") {
		if isIdentStart(ln[0]) || ln[0] == '\'' || ln[0] == '"' || ln[0] == '~' {
			*anchors++
			return true
		}
	}
	// Multi-line quoted config string / array item continuation (e.g. Nginx log_format or TOML array)
	if (ln[0] == '\'' || ln[0] == '"') && (strings.HasSuffix(ln, "'") || strings.HasSuffix(ln, `"`) || strings.HasSuffix(ln, ",") || strings.HasSuffix(ln, `\`)) {
		return true
	}
	// TOML key = value
	if eq := strings.IndexByte(ln, '='); eq > 0 {
		key := strings.TrimSpace(ln[:eq])
		val := strings.TrimSpace(ln[eq+1:])
		if isValidConfigKey(key) && len(val) > 0 {
			*anchors++
			return true
		}
	}
	// YAML key: value / key: / - list item (Envoy, Traefik YAML, Kubernetes, Docker Compose)
	if strings.HasPrefix(ln, "- ") || ln == "-" || ln == "---" {
		rest := strings.TrimSpace(strings.TrimPrefix(ln, "-"))
		if rest == "" || rest == "--" {
			return true
		}
		if colon := strings.IndexByte(rest, ':'); colon > 0 && isValidConfigKey(strings.TrimSpace(rest[:colon])) {
			*anchors++
			return true
		}
		return !strings.ContainsAny(rest, ";|&`$()")
	}
	if colon := strings.IndexByte(ln, ':'); colon > 0 {
		key := strings.TrimSpace(ln[:colon])
		if isValidConfigKey(key) {
			if colon == len(ln)-1 || ln[colon+1] == ' ' || ln[colon+1] == '\t' {
				*anchors++
				return true
			}
		}
	}
	// Apache space-separated directive (ServerName, DocumentRoot, ProxyPass, SSLEngine, LoadModule, RewriteRule, etc.)
	if sp := strings.IndexAny(ln, " \t"); sp > 1 {
		kw := ln[:sp]
		if isApacheDirectiveKeyword(kw) {
			*anchors++
			return true
		}
	}
	return false
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '@'
}

func isValidConfigKey(k string) bool {
	if len(k) == 0 || len(k) > 96 {
		return false
	}
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		k = k[1 : len(k)-1]
	}
	if len(k) == 0 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '/' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func isApacheDirectiveKeyword(kw string) bool {
	for i := 0; i < len(kw); i++ {
		c := kw[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	// Apache directives consistently use PascalCase or known lowercase config directives
	if kw[0] >= 'A' && kw[0] <= 'Z' {
		return true
	}
	switch strings.ToLower(kw) {
	case "include", "includeoptional", "listen", "user", "group", "servername", "serveradmin", "documentroot", "errorlog", "customlog", "proxypass", "proxypassreverse", "loadmodule":
		return true
	default:
		return false
	}
}

// isProvablyCleanIdentifierRequest performs a zero-allocation O(L) formal alphabet & grammar proof
// on REST/API requests whose path, query, headers, and flat JSON body consist strictly of bounded
// single-token identifiers ([A-Za-z0-9_-], <=40B, zero whitespace/escapes/operators/magic prefixes).
// Any request outside this strict subset falls through to full DissectHTTP + 64d->128d CascadeFunnel.
func isProvablyCleanIdentifierRequest(r *http.Request, sample p.Sample, inspectionBody []byte, bodyTruncated bool) bool {
	if bodyTruncated || len(inspectionBody) > 2048 || len(sample.Path) == 0 || len(sample.Path) > 256 {
		return false
	}
	for i := 0; i < len(sample.Path); i++ {
		c := sample.Path[i]
		if !(isStrictIdentByte(c) || c == '/') {
			return false
		}
	}
	if !isStrictIdentQuery(sample.Query) {
		return false
	}
	if r != nil {
		for k, vals := range r.Header {
			if containsDebugFold(k) {
				return false
			}
			allowBrowserPunct := strings.EqualFold(k, "User-Agent") || strings.EqualFold(k, "Accept") || strings.EqualFold(k, "Content-Type")
			for _, v := range vals {
				if len(v) > 256 || hasSuspiciousHeaderByte(v, allowBrowserPunct) || needsSecVecHeader(k, v) {
					return false
				}
			}
		}
	}
	if len(inspectionBody) == 0 {
		return true
	}
	return isStrictFlatIdentJSONObject(inspectionBody)
}

func isStrictIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func hasSerializedOrJWTPrefix(b []byte) bool {
	return bytes.HasPrefix(b, []byte("eyJ")) || bytes.HasPrefix(b, []byte("rO0AB")) || bytes.HasPrefix(b, []byte("gASV"))
}

func hasSerializedOrJWTPrefixStr(s string) bool {
	return strings.HasPrefix(s, "eyJ") || strings.HasPrefix(s, "rO0AB") || strings.HasPrefix(s, "gASV")
}

func containsDebugFold(s string) bool {
	if len(s) < 5 {
		return false
	}
	for i := 0; i <= len(s)-5; i++ {
		if (s[i]|0x20) == 'd' && (s[i+1]|0x20) == 'e' && (s[i+2]|0x20) == 'b' && (s[i+3]|0x20) == 'u' && (s[i+4]|0x20) == 'g' {
			return true
		}
	}
	return false
}

func hasSuspiciousHeaderByte(v string, allowBrowserPunct bool) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c > 0x7e {
			return true
		}
		switch c {
		case '\'', '$', '{', '}', '<', '>', '|', '`', '%', '\\':
			return true
		case ';', '(':
			if !allowBrowserPunct {
				return true
			}
		}
	}
	return false
}

func isStrictIdentQuery(q string) bool {
	if q == "" {
		return true
	}
	if len(q) > 512 {
		return false
	}
	start := 0
	for start <= len(q) {
		end := strings.IndexByte(q[start:], '&')
		var pair string
		if end < 0 {
			pair = q[start:]
			start = len(q) + 1
		} else {
			pair = q[start : start+end]
			start += end + 1
		}
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 || eq == len(pair)-1 {
			return false
		}
		key, val := pair[:eq], pair[eq+1:]
		if len(key) > 32 || len(val) > 40 || containsDebugFold(key) || hasSerializedOrJWTPrefixStr(val) {
			return false
		}
		for i := 0; i < len(key); i++ {
			if !isStrictIdentByte(key[i]) {
				return false
			}
		}
		for i := 0; i < len(val); i++ {
			if !isStrictIdentByte(val[i]) {
				return false
			}
		}
	}
	return true
}

func isStrictFlatIdentJSONObject(b []byte) bool {
	i := skipJSONWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return false
	}
	i = skipJSONWS(b, i+1)
	if i < len(b) && b[i] == '}' {
		return skipJSONWS(b, i+1) == len(b)
	}
	for {
		// Key string
		keyStart, next, ok := scanStrictIdentJSONString(b, i)
		if !ok || containsDebugFold(string(b[keyStart:next-1])) {
			return false
		}
		i = skipJSONWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return false
		}
		i = skipJSONWS(b, i+1)
		if i >= len(b) {
			return false
		}
		// Value: strict ident string, integer, true, false, or null
		switch b[i] {
		case '"':
			valStart, vNext, vOK := scanStrictIdentJSONString(b, i)
			if !vOK || hasSerializedOrJWTPrefix(b[valStart:vNext-1]) {
				return false
			}
			i = vNext
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			vStart := i
			if b[i] == '-' {
				i++
			}
			digits := 0
			for i < len(b) && b[i] >= '0' && b[i] <= '9' {
				i++
				digits++
			}
			if digits == 0 || (i-vStart) > 20 {
				return false
			}
		default:
			if bytes.HasPrefix(b[i:], []byte("true")) {
				i += 4
			} else if bytes.HasPrefix(b[i:], []byte("false")) {
				i += 5
			} else if bytes.HasPrefix(b[i:], []byte("null")) {
				i += 4
			} else {
				return false
			}
		}
		i = skipJSONWS(b, i)
		if i >= len(b) {
			return false
		}
		if b[i] == '}' {
			return skipJSONWS(b, i+1) == len(b)
		}
		if b[i] != ',' {
			return false
		}
		i = skipJSONWS(b, i+1)
	}
}

func skipJSONWS(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

func scanStrictIdentJSONString(b []byte, i int) (contentStart int, afterQuote int, ok bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, false
	}
	start := i + 1
	j := start
	for j < len(b) && b[j] != '"' {
		if !isStrictIdentByte(b[j]) || (j-start) >= 40 {
			return 0, 0, false
		}
		j++
	}
	if j >= len(b) || b[j] != '"' {
		return 0, 0, false
	}
	return start, j + 1, true
}

// isAuthenticRuleOrConfigRequest checks whether an HTTP request body is either a raw
// authentic WAF rule / DevOps configuration document or a bounded JSON API payload
// wrapping one (e.g. {"name":"...","source":"schema: firebreak-tpl/v1\n..."}) with
// zero smuggled exploit primitives in any field.
func isAuthenticRuleOrConfigRequest(raw []byte) bool {
	trim := bytes.TrimSpace(raw)
	if len(trim) < 48 || len(trim) > 128<<10 {
		return false
	}
	if _, ok := arbitrateAuthenticRuleOrConfigDoc(trim); ok {
		return true
	}
	if trim[0] != '{' || trim[len(trim)-1] != '}' {
		return false
	}
	var obj map[string]any
	if err := jsonUnmarshalStrict(trim, &obj); err != nil || len(obj) == 0 || len(obj) > 20 {
		return false
	}
	hasVerifiedDoc := false
	for k, v := range obj {
		if configHasSmuggledExploit([]byte(k)) {
			return false
		}
		if !checkAuthenticConfigJSONValue(v, &hasVerifiedDoc, 0) {
			return false
		}
	}
	return hasVerifiedDoc
}

func jsonUnmarshalStrict(b []byte, dst any) error {
	return json.Unmarshal(b, dst)
}

func checkAuthenticConfigJSONValue(v any, hasVerifiedDoc *bool, depth int) bool {
	if depth > 3 {
		return false
	}
	switch val := v.(type) {
	case nil, bool, float64:
		return true
	case string:
		if len(val) == 0 {
			return true
		}
		b := []byte(val)
		if len(b) >= 48 {
			if _, ok := arbitrateAuthenticRuleOrConfigDoc(b); ok {
				*hasVerifiedDoc = true
				return true
			}
		}
		if len(b) > 256 || configHasSmuggledExploit(b) {
			return false
		}
		return true
	case []any:
		if len(val) > 32 {
			return false
		}
		for _, item := range val {
			if !checkAuthenticConfigJSONValue(item, hasVerifiedDoc, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		if len(val) > 16 {
			return false
		}
		for mk, mv := range val {
			if configHasSmuggledExploit([]byte(mk)) || !checkAuthenticConfigJSONValue(mv, hasVerifiedDoc, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isBenignBrowser404AssetPath(rawPath string) bool {
	pStr, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(rawPath)), "?")
	switch pStr {
	case "/favicon.ico", "/favicon.png", "/favicon.svg", "/robots.txt", "/manifest.json", "/site.webmanifest", "/browserconfig.xml":
		return true
	}
	if strings.HasPrefix(pStr, "/apple-touch-icon") && strings.HasSuffix(pStr, ".png") {
		return true
	}
	if strings.HasPrefix(pStr, "/.well-known/") && !strings.Contains(pStr, "..") && !strings.Contains(pStr, "%") {
		return true
	}
	if strings.HasSuffix(pStr, ".js.map") || strings.HasSuffix(pStr, ".css.map") {
		return !strings.Contains(pStr, "..") && !strings.Contains(pStr, "%")
	}
	return false
}
