package engine

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
	yakutils "github.com/yaklang/yaklang/common/utils"
	"github.com/yaklang/yaklang/common/utils/lowhttp"
)

const (
	// MaxSecVecCandidateSlots caps per-request independent semantic vector slots at 16 via a
	// zero-allocation pre-risk min-heap, preventing parameter-flood CPU exhaustion while
	// defeating FIFO padding/overflow truncation bypasses.
	MaxSecVecCandidateSlots = 16

	hotspotLongThreshold = 512
	hotspotWindowBytes   = 256
)

type dissectedCandidate struct {
	loc       secvec.ParamLocation
	name      string
	value     string
	fullValue string
	preRisk   float32
	isHotspot bool
}

type secvecDissectResult struct {
	staticFastPath       bool
	benignDocSuppressed  bool
	contentTypeSpoofed   bool
	hasDuplicateJSONKeys bool
	hasHPP               bool
	decompressed         bool
	bombTruncated        bool
	fastSkipped          uint64
	totalExtracted       int
	embedCount           int
	candidates           []dissectedCandidate
	contextWire          []byte
}

// candidateMinHeap maintains the Top-16 highest pre-risk parameter slots in fixed stack/struct storage.
type candidateMinHeap struct {
	items [MaxSecVecCandidateSlots]dissectedCandidate
	size  int
}

func (h *candidateMinHeap) push(c dissectedCandidate) {
	if c.value == "" {
		return
	}
	// Deduplicate identical (loc, name, value) already in heap
	for i := 0; i < h.size; i++ {
		if h.items[i].loc == c.loc && h.items[i].name == c.name && h.items[i].value == c.value {
			if c.preRisk > h.items[i].preRisk {
				h.items[i].preRisk = c.preRisk
				h.siftDown(i)
				h.siftUp(i)
			}
			return
		}
	}
	if h.size < MaxSecVecCandidateSlots {
		h.items[h.size] = c
		h.siftUp(h.size)
		h.size++
		return
	}
	if c.preRisk <= h.items[0].preRisk {
		return
	}
	h.items[0] = c
	h.siftDown(0)
}

func (h *candidateMinHeap) siftUp(idx int) {
	for idx > 0 {
		parent := (idx - 1) / 2
		if h.items[idx].preRisk >= h.items[parent].preRisk {
			break
		}
		h.items[idx], h.items[parent] = h.items[parent], h.items[idx]
		idx = parent
	}
}

func (h *candidateMinHeap) siftDown(idx int) {
	for {
		left := 2*idx + 1
		right := left + 1
		smallest := idx
		if left < h.size && h.items[left].preRisk < h.items[smallest].preRisk {
			smallest = left
		}
		if right < h.size && h.items[right].preRisk < h.items[smallest].preRisk {
			smallest = right
		}
		if smallest == idx {
			break
		}
		h.items[idx], h.items[smallest] = h.items[smallest], h.items[idx]
		idx = smallest
	}
}

// sortedDescending returns heap elements ordered from highest preRisk to lowest.
func (h *candidateMinHeap) sortedDescending() []dissectedCandidate {
	if h.size == 0 {
		return nil
	}
	out := make([]dissectedCandidate, h.size)
	copy(out, h.items[:h.size])
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 && out[j].preRisk < cur.preRisk {
			out[j+1] = out[j]
			j--
		}
		out[j+1] = cur
	}
	return out
}

// dissectHTTPRequestForSecVec implements the 4-Zone request purifier backed by yaklang/lowhttp
// primitives, decoded Gate-1 fast-skip, 256B intra-parameter hotspot window slicing (anti-WAF-A-MoLE),
// and a global Top-16 pre-risk min-heap. Designed as a self-contained pure dissector ready for
// subsequent upstreaming into secvec v0.2.5.
func dissectHTTPRequestForSecVec(
	r *http.Request,
	sample p.Sample,
	inspectionBody []byte,
	mp *firetpl.MultipartView,
	bodyTruncated bool,
) secvecDissectResult {
	var res secvecDissectResult
	reqHost := p.CanonicalHost(sample.Host)
	if reqHost == "" && r != nil {
		reqHost = p.CanonicalHost(r.Host)
	}

	rawURI := sample.Path
	if r != nil && r.RequestURI != "" && strings.HasPrefix(r.RequestURI, "/") {
		rawURI = r.RequestURI
	}
	rawPath, rawQuery, _ := strings.Cut(rawURI, "?")
	if rawQuery == "" && sample.Query != "" {
		rawQuery = sample.Query
	}

	// ==================== Zone 0: Static Extension Fast-Path ====================
	keepPath := isSensitiveDissectorURIPath(rawPath)
	if !keepPath && shouldBypassSecVecStaticFastPath(sample.Method, rawPath, rawQuery, inspectionBody, r) {
		res.staticFastPath = true
		return res
	}

	if len(inspectionBody) > 0 {
		decBody, wasDec, wasTrunc := prepareInspectionBodyForSecVec(r, sample, inspectionBody)
		if wasDec {
			inspectionBody = decBody
			res.decompressed = true
		}
		if wasTrunc {
			res.bombTruncated = true
		}
	}

	var heap candidateMinHeap
	addCandidate := func(loc secvec.ParamLocation, key, rawVal string, bonus float32) {
		if rawVal == "" {
			return
		}
		res.totalExtracted++
		// 1. Authenticate complete WAF rules / multi-line DevOps configs on raw uncorrupted value first
		// (preserving regex '+' quantifiers and literal '%2e'/'%00' signatures in FireTpl/Suricata rules).
		if len(rawVal) >= 48 && !strings.Contains(key, "__proto__") {
			if _, ok := arbitrateAuthenticRuleOrConfigDoc([]byte(rawVal)); ok {
				res.benignDocSuppressed = true
				return
			}
		}

		decoded := decodeParamValueBounded(rawVal)
		// Normalize deceptive URLs (user@host, hex/int/octal/IPv6-mapped IPv4) & exempt clean same-origin redirects
		if looksLikeURLCandidate(decoded) {
			normURL, sameOriginClean, isDeceptiveOrIMDS := normalizeAndClassifyURLForSecVec(decoded, reqHost)
			if sameOriginClean && loc != secvec.LocPath {
				res.fastSkipped++
				return
			}
			if normURL != "" {
				decoded = normURL
			}
			if isDeceptiveOrIMDS {
				bonus += 6.0
			}
		}

		if decoded != rawVal && len(decoded) >= 48 && !strings.Contains(key, "__proto__") {
			if _, ok := arbitrateAuthenticRuleOrConfigDoc([]byte(decoded)); ok {
				res.benignDocSuppressed = true
				return
			}
		}

		// Gate 1: Tightened Zero-Allocation Fast-Skip on decoded value
		if shouldFastSkipCleanScalar(key, decoded) {
			res.fastSkipped++
			return
		}

		valToScore := decoded
		if isSuspiciousDissectorKey(key) {
			if key == "__proto__" || key == "constructor" || key == "prototype" {
				valToScore = `{"` + key + `":{"polluted":1}}`
				bonus += 5.0
			} else {
				valToScore = key + "=" + decoded
				bonus += 3.0
			}
		}

		fullDoc := valToScore
		if len(fullDoc) > 64<<10 {
			fullDoc = fullDoc[:64<<10]
		}
		score := computeSyntaxPreRisk(key, valToScore, loc) + bonus
		if len(valToScore) > hotspotLongThreshold {
			// Intra-parameter 256B hotspot slicing to defeat WAF-A-MoLE benign prose dilution in Stage-2,
			// while retaining fullDoc for Stage-2.5 AnalyzeDocument technical document arbitration.
			slice, sliceWeightSum := extractHotspotWindow256(valToScore)
			if slice != "" && sliceWeightSum >= 6 {
				sliceScore := computeSyntaxPreRisk(key, slice, loc) + bonus + 1.5
				if score > sliceScore {
					sliceScore = score
				}
				heap.push(dissectedCandidate{
					loc:       loc,
					name:      key,
					value:     slice,
					fullValue: fullDoc,
					preRisk:   sliceScore,
					isHotspot: true,
				})
				return
			}
			if len(valToScore) > 2048 {
				valToScore = valToScore[:2048]
			}
		}
		heap.push(dissectedCandidate{
			loc:       loc,
			name:      key,
			value:     valToScore,
			fullValue: fullDoc,
			preRisk:   score,
		})
	}

	// ==================== Zone 1: Method + Path / Complete URI ====================
	extractZone1PathAndQuery(rawPath, rawQuery, keepPath, &res, addCandidate)

	// ==================== Zone 2: Header Value 3-Category Governance (+ Trailers) ====================
	keptContextHeaders := extractZone2Headers(r, sample, reqHost, addCandidate)

	// ==================== Zone 3: Body by Content-Type + 16B Magic Sniff-First ====================
	extractZone3Body(sample.ContentType(), inspectionBody, mp, &res, addCandidate)

	res.candidates = heap.sortedDescending()
	res.contextWire = buildContextHeaderWireForSecVec(sample.Method, rawPath, sample.Host, keptContextHeaders, res.contentTypeSpoofed, res.hasDuplicateJSONKeys)
	return res
}

func shouldBypassSecVecStaticFastPath(method, rawPath, rawQuery string, body []byte, r *http.Request) bool {
	if (method != http.MethodGet && method != http.MethodHead) || rawQuery != "" || len(body) > 0 {
		return false
	}
	if rawPath == "" || rawPath[0] != '/' || len(rawPath) > 512 {
		return false
	}
	// Reject any parser-differential characters or traversal markers immediately
	if strings.ContainsAny(rawPath, ";\\%<>'\"`${}()|\x00\r\n") || strings.Contains(rawPath, "..") || strings.Contains(rawPath, "//") {
		return false
	}
	// Reject PHP/JSP/ASP PathInfo masquerading (e.g. /upload/shell.php/logo.png)
	lowerPath := strings.ToLower(rawPath)
	segments := strings.Split(strings.Trim(lowerPath, "/"), "/")
	if len(segments) == 0 {
		return false
	}
	for i := 0; i+1 < len(segments); i++ {
		seg := segments[i]
		for _, dynExt := range []string{".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".do", ".action", ".env", ".git"} {
			if strings.HasSuffix(seg, dynExt) || seg == dynExt {
				return false
			}
		}
	}
	// Use yaklang lowhttp.GetPathSuffix to accurately handle CDN modifiers like logo.png!200w or avatar.jpg@100w
	ext := strings.ToLower(lowhttp.GetPathSuffix(rawPath))
	switch ext {
	case ".css", ".js", ".mjs", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".eot":
	default:
		return false
	}
	// Verify no URL-override headers or smuggled header attacks exist on this static request
	if r != nil {
		for k, vals := range r.Header {
			kl := strings.ToLower(k)
			if kl == "x-original-url" || kl == "x-rewrite-url" || kl == "x-override-url" {
				return false
			}
			for _, v := range vals {
				if headerHasExploitMetachars(kl, v) || needsSecVecHeader(kl, v) {
					return false
				}
			}
		}
	}
	return true
}

func headerHasExploitMetachars(kLower, v string) bool {
	if v == "" {
		return false
	}
	lv := strings.ToLower(v)
	if containsCloudIMDSHost(lv) || strings.Contains(lv, "gopher://") || strings.Contains(lv, "dict://") || strings.Contains(lv, "file://") ||
		strings.Contains(lv, "${") || strings.Contains(lv, "{{") || strings.Contains(lv, "<script") || strings.Contains(lv, "<!entity") {
		return true
	}
	if kLower == "referer" || kLower == "origin" || kLower == "user-agent" || kLower == "accept" || kLower == "accept-language" ||
		kLower == "if-none-match" || kLower == "if-modified-since" || kLower == "cookie" {
		// Normal browser headers commonly contain (), ;, ", /
		return strings.ContainsAny(v, "<>`|\\\x00\r\n")
	}
	return strings.ContainsAny(v, "<>`$|\\\x00\r\n")
}

// Preserve the whole path as evidence before the static shortcut and segment
// splitting. Admission alone does not change the verdict or the candidate limit.
func isSensitiveDissectorURIPath(path string) bool {
	var prev string
	for path != "" {
		var part string
		part, path, _ = strings.Cut(path, "/")
		if part == "" {
			continue
		}
		part = strings.ToLower(part)
		if part[0] == '.' && part != ".well-known" {
			return true
		}
		switch part {
		case "wp-config", "wp-config.php", "web.config", "id_rsa", "id_ed25519", "id_dsa", "authorized_keys",
			"credentials.json", "accesstokens.json", "client_secret", "aws-secret", "secrets.yml",
			"database.yml", "databases.yml", "parameters.yml", "laravel.log", "debug.log", "error.log",
			"boaform", "actuator", "telescope", "invokefunction", "web-inf", "meta-inf", "phpinfo", "phpinfo.php", "settings.php":
			return true
		case "_catalog":
			if prev == "v2" {
				return true
			}
		case "passwd", "shadow", "env.php", "local.xml":
			if prev == "etc" {
				return true
			}
		case "self":
			if prev == "proc" {
				return true
			}
		}
		if i := strings.LastIndexByte(part, '.'); i >= 0 {
			switch part[i:] {
			case ".env", ".bak", ".swp", ".old", ".save", ".pem", ".key", ".tfvars", ".sql", ".sqlite":
				return true
			case ".gz", ".zip":
				if strings.HasSuffix(part[:i], ".sql") {
					return true
				}
			case ".json":
				if strings.HasSuffix(part[:i], ".tfvars") || strings.HasPrefix(part, "client_secret") {
					return true
				}
			}
		}
		if strings.HasSuffix(part, "~") || strings.HasPrefix(part, "aws.env.") || strings.HasPrefix(part, "_.env.") {
			return true
		}
		prev = part
	}
	return false
}

func extractZone1PathAndQuery(rawPath, rawQuery string, keepPath bool, res *secvecDissectResult, add func(secvec.ParamLocation, string, string, float32)) {
	if rawPath != "" && rawPath != "/" {
		// Keep the original path when slash splitting could cut a comment in two.
		hasPathAnomaly := strings.Contains(rawPath, "/**/") || strings.ContainsAny(rawPath, "%;\\'\"<>`${}()|") || strings.Contains(rawPath, "..")
		if keepPath || hasPathAnomaly {
			add(secvec.LocPath, "_uri_path", rawPath, 2.5)
		}
		for i, seg := range strings.Split(strings.Trim(rawPath, "/"), "/") {
			if seg == "" {
				continue
			}
			if strings.ContainsAny(seg, "%;\\'\"<>`${}()|=") || seg == ".." || strings.Contains(seg, "..") {
				add(secvec.LocPath, "path."+strconv.Itoa(i), seg, 2.0)
			}
		}
	}
	if rawQuery == "" {
		return
	}
	if !strings.Contains(rawQuery, "=") {
		add(secvec.LocQuery, "_bare_query", rawQuery, 1.5)
		return
	}
	extractKVWithHPP(rawQuery, secvec.LocQuery, res, add)
}

func extractKVWithHPP(rawKV string, loc secvec.ParamLocation, res *secvecDissectResult, add func(secvec.ParamLocation, string, string, float32)) {
	qp := lowhttp.ParseQueryParams(rawKV)
	if qp == nil || len(qp.Items) == 0 {
		return
	}
	var seen map[string]string
	var hppJoined map[string]*strings.Builder
	for _, item := range qp.Items {
		if item == nil {
			continue
		}
		k := item.Key
		v := item.Value
		if k == "" && v == "" && item.Raw != "" {
			add(loc, "_raw_item", item.Raw, 1.0)
			continue
		}
		add(loc, k, v, 0)
		if k != "" && v != "" {
			if seen == nil {
				seen = make(map[string]string, 8)
			}
			if prev, exists := seen[k]; exists {
				res.hasHPP = true
				if hppJoined == nil {
					hppJoined = make(map[string]*strings.Builder, 2)
				}
				b := hppJoined[k]
				if b == nil {
					b = &strings.Builder{}
					b.WriteString(decodeParamValueBounded(prev))
					hppJoined[k] = b
				}
				if b.Len() < 1024 {
					b.WriteByte(',')
					b.WriteString(decodeParamValueBounded(v))
				}
			} else {
				seen[k] = v
			}
		}
	}
	for k, b := range hppJoined {
		add(loc, k+"[hpp]", b.String(), 2.0)
	}
}

func extractZone2Headers(
	r *http.Request,
	sample p.Sample,
	reqHost string,
	add func(secvec.ParamLocation, string, string, float32),
) [][2]string {
	var contextHdrs [][2]string
	inspectHeader := func(rawKey, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		kl := strings.ToLower(strings.TrimSpace(rawKey))
		switch kl {
		case "x-firebreak-real-ip", "x-firebreak-entry", "x-firebreak-proto":
			return
		case "accept", "accept-encoding", "connection", "cache-control", "pragma",
			"upgrade-insecure-requests", "dnt", "te", "priority",
			"sec-fetch-site", "sec-fetch-dest", "sec-fetch-user", "sec-fetch-mode",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "content-length":
			contextHdrs = append(contextHdrs, [2]string{rawKey, val})
			if strings.ContainsAny(val, "<>`${}|\\\x00\r\n") {
				add(secvec.LocHeader, kl, val, 3.0)
			}
		case "referer", "origin":
			// Zone 2A: Natural URL headers — never pass benign http(s) URLs into payload classifier
			if frag, suspicious := extractSuspiciousNavHeaderFragment(val, reqHost); suspicious {
				add(secvec.LocHeader, kl, frag, 3.5)
			}
		case "host":
			contextHdrs = append(contextHdrs, [2]string{"Host", val})
			if strings.ContainsAny(val, "'\"${}<>;/\\@") {
				add(secvec.LocHeader, "host", val, 3.5)
			}
		case "x-forwarded-for", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "x-custom-ip-authorization":
			vl := strings.ToLower(val)
			if strings.Contains(vl, "127.0.0.1") || strings.Contains(vl, "localhost") || strings.Contains(vl, "::1") || strings.Contains(vl, "0.0.0.0") {
				contextHdrs = append(contextHdrs, [2]string{rawKey, val})
			}
			if !isBenignProxyHeader(val) {
				add(secvec.LocHeader, kl, val, 3.0)
			}
		case "user-agent":
			// Preserve UA in synthetic context headers for BrowserUA/ScannerUA scoring,
			// and surface scanner products and numeric predicates to the cascade.
			contextHdrs = append(contextHdrs, [2]string{"User-Agent", val})
			if needsSecVecHeader(kl, val) || strings.Contains(val, "${") || strings.Contains(val, "$(") || strings.ContainsAny(val, "'\"<>`|\\\x00") {
				add(secvec.LocHeader, "user-agent", val, 3.5)
			}
		case "accept-language":
			contextHdrs = append(contextHdrs, [2]string{"Accept-Language", val})
			if strings.ContainsAny(val, "<>'\"`${}()\\|%") {
				add(secvec.LocHeader, kl, val, 2.5)
			}
		case "cookie":
			contextHdrs = append(contextHdrs, [2]string{"Cookie", "present=1"})
			extractSuspiciousCookies(val, add)
		case "authorization", "x-api-key", "x-auth-token":
			contextHdrs = append(contextHdrs, [2]string{"Authorization", "Bearer present"})
			token := val
			if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
				token = strings.TrimSpace(token[7:])
			} else if len(token) > 6 && strings.EqualFold(token[:6], "basic ") {
				token = strings.TrimSpace(token[6:])
			}
			if isSuspiciousAuthOrCookieValue(token) {
				add(secvec.LocHeader, kl, token, 2.5)
			}
		case "x-original-url", "x-rewrite-url", "x-override-url":
			contextHdrs = append(contextHdrs, [2]string{rawKey, val})
			add(secvec.LocHeader, kl, val, 4.0)
		case "x-signature", "x-hub-signature", "x-hub-signature-256", "x-stripe-signature", "x-webhook-token", "x-slack-signature":
			contextHdrs = append(contextHdrs, [2]string{rawKey, "sig"})
			if strings.ContainsAny(val, "<>'\"`${}();|\\") {
				add(secvec.LocHeader, kl, val, 2.5)
			}
		default:
			// Zone 2C: conditional & generic X-* headers default to exempt unless suspicious syntax appears
			if needsSecVecHeader(kl, val) || strings.Contains(val, "..") || strings.Contains(val, "${") || strings.Contains(val, "{{") ||
				strings.ContainsAny(val, "<>'\"`();|\\\x00") || containsCloudIMDSHost(strings.ToLower(val)) {
				add(secvec.LocHeader, kl, val, 2.0)
			}
		}
	}

	if len(sample.Headers) > 0 {
		for _, k := range sample.HeaderOrder {
			for _, v := range sample.Headers[k] {
				inspectHeader(k, v)
			}
		}
	} else if r != nil {
		for k, vals := range r.Header {
			for _, v := range vals {
				inspectHeader(k, v)
			}
		}
	}
	if r != nil && len(r.Trailer) > 0 {
		for k, vals := range r.Trailer {
			for _, v := range vals {
				inspectHeader("trailer-"+k, v)
			}
		}
	}
	return contextHdrs
}

func extractSuspiciousNavHeaderFragment(val, reqHost string) (string, bool) {
	if isBenignNavURLHeader(val) {
		// Double-check against obfuscated decimal/hex/octal/user@host IMDS tricks in Referer!
		_, _, deceptiveOrIMDS := normalizeAndClassifyURLForSecVec(val, reqHost)
		if !deceptiveOrIMDS {
			return "", false
		}
	}
	normURL, _, deceptiveOrIMDS := normalizeAndClassifyURLForSecVec(val, reqHost)
	if deceptiveOrIMDS {
		if normURL != "" {
			return normURL, true
		}
		return val, true
	}
	// Strip clean scheme://host/path shell so only the injected query/path payload is classified (never SSRF on normal host!)
	u := yakutils.ParseStringToUrl(val)
	if u != nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.User == nil {
		var frag strings.Builder
		if strings.ContainsAny(u.Path, "<>'\"`${}();|\\") || strings.Contains(u.Path, "..") {
			frag.WriteString(u.Path)
		}
		if u.RawQuery != "" {
			if frag.Len() > 0 {
				frag.WriteByte('?')
			}
			frag.WriteString(decodeParamValueBounded(u.RawQuery))
		}
		if frag.Len() > 0 {
			return frag.String(), true
		}
		if !strings.ContainsAny(val, "<>'\"`${}();|\\\x00\r\n") {
			return "", false
		}
	}
	return val, true
}

func extractSuspiciousCookies(cookieHdr string, add func(secvec.ParamLocation, string, string, float32)) {
	for _, part := range strings.Split(cookieHdr, ";") {
		pTrim := strings.TrimSpace(part)
		if pTrim == "" {
			continue
		}
		k, v, ok := strings.Cut(pTrim, "=")
		if !ok {
			if isSuspiciousAuthOrCookieValue(pTrim) {
				add(secvec.LocCookie, "_cookie", pTrim, 2.0)
			}
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if isSuspiciousDissectorKey(k) || isSuspiciousAuthOrCookieValue(v) {
			add(secvec.LocCookie, k, v, 2.0)
		}
	}
}

func isSuspiciousAuthOrCookieValue(v string) bool {
	if v == "" {
		return false
	}
	for _, magic := range []string{"rO0AB", "gASV", "ACED0005", "aced0005", "O:", "a:", "C:", "PD9waHA"} {
		if strings.HasPrefix(v, magic) {
			return true
		}
	}
	// Check JWT alg:none header (`eyJhbGciOiJub25l` / `eyJ0eXAiOiJKV1QiLCJhbGciOiJub25l`)
	if strings.HasPrefix(v, "eyJ") && (strings.Contains(v, "ub25l") || strings.HasSuffix(v, ".")) {
		return true
	}
	decoded := decodeParamValueBounded(v)
	return hasSQLValueCue(decoded) || strings.Contains(decoded, "${") || strings.Contains(decoded, "{{") || strings.Contains(decoded, "..") ||
		strings.ContainsAny(decoded, "<>'\"`();|\\\x00\r\n")
}

func extractZone3Body(
	contentType string,
	body []byte,
	mp *firetpl.MultipartView,
	res *secvecDissectResult,
	add func(secvec.ParamLocation, string, string, float32),
) {
	if len(body) == 0 && mp == nil {
		return
	}
	// 1. Multipart/form-data: reuse Edge's zero-copy boundary-jumped MultipartView
	if mp != nil && len(mp.Parts) > 0 {
		for _, part := range mp.Parts {
			if part.Filename != "" {
				add(secvec.LocBody, "filename:"+part.Name, part.Filename, 1.5)
			}
			if !part.IsFile {
				if part.TextValue != "" {
					add(secvec.LocBody, part.Name, part.TextValue, 0)
				}
			} else if !part.VerifiedBinary && len(part.FileHead) > 0 {
				// Non-binary or script/polyglot file upload head
				head := part.FileHead
				if len(head) > 4096 {
					head = head[:4096]
				}
				if isMostlyPrintableUTF8(head) {
					add(secvec.LocBody, "file:"+part.Filename, string(head), 2.0)
				}
			}
		}
		return
	}

	trim := bytes.TrimSpace(body)
	if len(trim) == 0 {
		return
	}
	ctLower := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ctLower, ';'); semi >= 0 {
		ctLower = strings.TrimSpace(ctLower[:semi])
	}

	if strings.HasPrefix(ctLower, "application/grpc") || ctLower == "application/x-protobuf" || strings.Contains(ctLower, "connect+proto") {
		if extractGRPCWebCandidatesForSecVec(ctLower, body, res, add) {
			return
		}
	}

	// 2. Sniff-First Anti-Content-Type Spoofing Check
	declaredBinary := strings.HasPrefix(ctLower, "image/") ||
		strings.HasPrefix(ctLower, "video/") ||
		strings.HasPrefix(ctLower, "audio/") ||
		strings.HasPrefix(ctLower, "font/") ||
		ctLower == "application/pdf" ||
		ctLower == "application/zip" ||
		ctLower == "application/octet-stream" ||
		strings.HasPrefix(ctLower, "application/grpc") ||
		ctLower == "application/x-protobuf"

	if declaredBinary {
		if firetpl.IsVerifiedBinaryMediaBytes(body, "") || !looksLikeStructuredOrPrintableText(trim) {
			// Authentic binary media stream: check only serialization magic prefixes, skip text vectors
			checkBinarySerializationMagic(body, add)
			return
		}
		// Content-Type claimed image/png or binary, yet body is structured JSON/XML/Form ASCII!
		res.contentTypeSpoofed = true
	}

	spoofBonus := float32(0)
	if res.contentTypeSpoofed {
		spoofBonus = 3.0
	}

	// 3. Authentic full-body WAF rule / DevOps configuration document check
	if len(trim) >= 48 && len(trim) <= 128<<10 {
		if _, ok := arbitrateAuthenticRuleOrConfigDoc(trim); ok {
			res.benignDocSuppressed = true
			return
		}
	}

	// 4. Route by actual + declared structure
	switch {
	case trim[0] == '{' || trim[0] == '[' || strings.Contains(ctLower, "json") || strings.Contains(ctLower, "graphql"):
		if strings.Contains(ctLower, "graphql") && trim[0] != '{' {
			// Raw GraphQL query body: check only if smuggled non-GraphQL exploit markers exist
			if configHasSmuggledExploit(trim) {
				add(secvec.LocBody, "graphql_query", string(trim[:min(len(trim), 2048)]), 2.0+spoofBonus)
			}
			return
		}
		scanJSONStreamForSecVec(trim, strings.Contains(ctLower, "graphql"), spoofBonus, res, add)
	case strings.Contains(ctLower, "xml") || bytes.HasPrefix(trim, []byte("<?xml")) || bytes.HasPrefix(bytes.ToLower(trim), []byte("<!doctype")) || (trim[0] == '<' && bytes.Contains(trim[:min(len(trim), 256)], []byte("</"))):
		scanXMLForSecVec(trim, spoofBonus, add)
	case strings.Contains(ctLower, "x-www-form-urlencoded") || (bytes.Contains(trim, []byte("=")) && !bytes.ContainsAny(trim[:min(len(trim), 256)], "\r\n{}")):
		extractKVWithHPP(string(trim), secvec.LocBody, res, func(loc secvec.ParamLocation, k, v string, b float32) {
			add(loc, k, v, b+spoofBonus)
		})
	default:
		if !isMostlyPrintableUTF8(trim[:min(len(trim), 512)]) {
			checkBinarySerializationMagic(body, add)
			return
		}
		add(secvec.LocBody, "_body", string(trim), spoofBonus)
	}
}

func checkBinarySerializationMagic(body []byte, add func(secvec.ParamLocation, string, string, float32)) {
	if len(body) < 4 {
		return
	}
	// Java ObjectInputStream magic 0xACED0005 or Python pickle PROTO 2..5 (\x80\x02..\x80\x05)
	if (body[0] == 0xac && body[1] == 0xed && body[2] == 0x00 && body[3] == 0x05) ||
		(body[0] == 0x80 && body[1] >= 0x02 && body[1] <= 0x05 && len(body) < 64<<10) {
		add(secvec.LocBody, "_binary_magic", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==", 6.0)
	}
}

// scanJSONStreamForSecVec performs single-pass streaming JSON extraction using yaklang's
// jsonStringReader escape semantics, tracking same-object duplicate keys (WAFFLED differential)
// and extracting all string leaves + dangerous keys across arbitrary object/array nesting.
func scanJSONStreamForSecVec(
	b []byte,
	isGraphQLHint bool,
	bonus float32,
	res *secvecDissectResult,
	add func(secvec.ParamLocation, string, string, float32),
) {
	type scopeFrame struct {
		isObj    bool
		expectV  bool
		lastKey  string
		seenKeys map[string]struct{}
	}
	stack := make([]scopeFrame, 0, 16)
	n := len(b)

	for i := 0; i < n; {
		c := b[i]
		if c <= ' ' {
			i++
			continue
		}
		switch c {
		case '{':
			stack = append(stack, scopeFrame{isObj: true})
			i++
		case '[':
			parentKey := "json_item"
			if len(stack) > 0 && stack[len(stack)-1].lastKey != "" {
				parentKey = stack[len(stack)-1].lastKey
			}
			stack = append(stack, scopeFrame{isObj: false, expectV: true, lastKey: parentKey})
			i++
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if len(stack) > 0 && stack[len(stack)-1].isObj {
				stack[len(stack)-1].expectV = false
			}
			i++
		case ':':
			if len(stack) > 0 {
				stack[len(stack)-1].expectV = true
			}
			i++
		case ',':
			if len(stack) > 0 {
				if stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectV = false
				} else {
					stack[len(stack)-1].expectV = true
				}
			}
			i++
		case '"':
			decodedStr, next := readAndUnescapeJSONStringYak(b, i)
			i = next
			j := i
			for j < n && b[j] <= ' ' {
				j++
			}
			isKey := j < n && b[j] == ':' && len(stack) > 0 && stack[len(stack)-1].isObj && !stack[len(stack)-1].expectV
			if isKey {
				top := &stack[len(stack)-1]
				top.lastKey = decodedStr
				if top.seenKeys == nil {
					top.seenKeys = make(map[string]struct{}, 8)
				}
				if _, dup := top.seenKeys[decodedStr]; dup {
					res.hasDuplicateJSONKeys = true
				} else if len(top.seenKeys) < 128 {
					top.seenKeys[decodedStr] = struct{}{}
				}
				if isSuspiciousDissectorKey(decodedStr) {
					add(secvec.LocBody, decodedStr, decodedStr, 4.0+bonus)
				}
			} else {
				keyName := "json_item"
				if len(stack) > 0 && stack[len(stack)-1].lastKey != "" {
					keyName = stack[len(stack)-1].lastKey
				}
				// For GraphQL JSON `{ "query": "{ users { id name } }", "variables": {...} }`,
				// exempt benign GraphQL query AST skeletons unless smuggled exploit syntax is present.
				if (isGraphQLHint || keyName == "query") && looksLikeCleanGraphQLQuery(decodedStr) && !configHasSmuggledExploit([]byte(decodedStr)) {
					res.fastSkipped++
				} else {
					dupBonus := bonus
					if res.hasDuplicateJSONKeys {
						dupBonus += 1.5
					}
					add(secvec.LocBody, keyName, decodedStr, dupBonus)
				}
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectV = false
				}
			}
		default:
			// Scalar literal (number / true / false / null) — fast scan past token, 0 vector work!
			start := i
			for i < n && b[i] > ' ' && b[i] != ',' && b[i] != '}' && b[i] != ']' && b[i] != ':' {
				i++
			}
			if i > start {
				res.totalExtracted++
				res.fastSkipped++
			} else {
				i++
			}
			if len(stack) > 0 && stack[len(stack)-1].isObj {
				stack[len(stack)-1].expectV = false
			}
		}
	}
}

// readAndUnescapeJSONStringYak reads a quoted JSON string starting at b[quoteIdx] == '"'
// and unescapes \uXXXX (including surrogate pairs), \xNN, and standard escapes via yaklang's
// streaming jsonStringReader when backslashes are present.
func readAndUnescapeJSONStringYak(b []byte, quoteIdx int) (string, int) {
	n := len(b)
	i := quoteIdx + 1
	hasEscape := false
	for i < n {
		c := b[i]
		if c == '\\' {
			hasEscape = true
			i += 2
			continue
		}
		if c == '"' {
			rawContent := b[quoteIdx+1 : i]
			if !hasEscape {
				return string(rawContent), i + 1
			}
			quoted := b[quoteIdx : i+1]
			jr := yakutils.JSONStringReader(bytes.NewReader(quoted))
			if decoded, err := io.ReadAll(io.LimitReader(jr, int64(len(quoted))+64)); err == nil && len(decoded) > 0 && !bytes.Equal(decoded, quoted) {
				return string(decoded), i + 1
			}
			return string(unescapeJSONParamBytes(string(rawContent))), i + 1
		}
		i++
	}
	rawTail := string(b[quoteIdx+1:])
	if hasEscape {
		return string(unescapeJSONParamBytes(rawTail)), n
	}
	return rawTail, n
}

func scanXMLForSecVec(b []byte, bonus float32, add func(secvec.ParamLocation, string, string, float32)) {
	lower := bytes.ToLower(b)
	if idx := bytes.Index(lower, []byte("<!doctype")); idx >= 0 {
		end := idx + min(len(b)-idx, 1024)
		add(secvec.LocBody, "xml_doctype", string(b[idx:end]), 5.0+bonus)
	} else if idx := bytes.Index(lower, []byte("<!entity")); idx >= 0 {
		end := idx + min(len(b)-idx, 1024)
		add(secvec.LocBody, "xml_entity", string(b[idx:end]), 5.5+bonus)
	}
	// Extract XML text nodes and quoted attribute values while stripping clean tag skeletons
	n := len(b)
	inTag := false
	lastTag := "xml_text"
	textStart := 0
	for i := 0; i < n; i++ {
		if !inTag {
			if b[i] == '<' {
				if i > textStart {
					txt := strings.TrimSpace(string(b[textStart:i]))
					if txt != "" {
						add(secvec.LocBody, lastTag, txt, bonus)
					}
				}
				if bytes.HasPrefix(b[i:], []byte("<![CDATA[")) {
					cdataStart := i + 9
					if end := bytes.Index(b[cdataStart:], []byte("]]>")); end >= 0 {
						add(secvec.LocBody, lastTag+":cdata", string(b[cdataStart:cdataStart+end]), 1.5+bonus)
						i = cdataStart + end + 2
						textStart = i + 1
						continue
					}
				}
				inTag = true
				// Read tag name
				tStart := i + 1
				if tStart < n && b[tStart] != '/' && b[tStart] != '!' && b[tStart] != '?' {
					tEnd := tStart
					for tEnd < n && b[tEnd] > ' ' && b[tEnd] != '>' && b[tEnd] != '/' {
						tEnd++
					}
					if tEnd > tStart && tEnd-tStart <= 48 {
						lastTag = string(b[tStart:tEnd])
					}
				}
			}
		} else {
			if b[i] == '"' || b[i] == '\'' {
				q := b[i]
				aStart := i + 1
				i++
				for i < n && b[i] != q {
					i++
				}
				attrVal := strings.TrimSpace(string(b[aStart:min(i, n)]))
				// Skip standard XML namespace URIs (`http://schemas.xmlsoap.org/...`, `http://www.w3.org/...`)
				if attrVal != "" && !isStandardXMLNamespaceURI(attrVal) {
					add(secvec.LocBody, lastTag+"@attr", attrVal, bonus)
				}
			} else if b[i] == '>' {
				inTag = false
				textStart = i + 1
			}
		}
	}
}

func isStandardXMLNamespaceURI(v string) bool {
	lv := strings.ToLower(v)
	return strings.HasPrefix(lv, "http://www.w3.org/") ||
		strings.HasPrefix(lv, "https://www.w3.org/") ||
		strings.HasPrefix(lv, "http://schemas.xmlsoap.org/") ||
		strings.HasPrefix(lv, "http://schemas.openxmlformats.org/") ||
		strings.HasPrefix(lv, "urn:oasis:names:")
}

func looksLikeCleanGraphQLQuery(s string) bool {
	trim := strings.TrimSpace(s)
	if len(trim) < 6 {
		return false
	}
	return (strings.HasPrefix(trim, "query") || strings.HasPrefix(trim, "mutation") || strings.HasPrefix(trim, "{")) &&
		strings.HasSuffix(trim, "}") && !strings.ContainsAny(trim, ";`|\\")
}

func hasPercentHexEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHexDigitByte(s[i+1]) && isHexDigitByte(s[i+2]) {
			return true
		}
	}
	return false
}

func isHexDigitByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// decodeParamValueBounded safely unescapes up to 2 layers of %XX percent-encoding without
// mangling literal '+' operators in JSON, JavaScript, regex quantifiers, or Base64 strings
// (query/form '+' spaces are already decoded upstream by lowhttp.ParseQueryParams).
func decodeParamValueBounded(s string) string {
	if s == "" || len(s) > 16384 || !hasPercentHexEscape(s) {
		return s
	}
	cur := s
	for pass := 0; pass < 2; pass++ {
		if !hasPercentHexEscape(cur) {
			break
		}
		unesc, err := url.PathUnescape(cur)
		if err != nil || unesc == cur {
			break
		}
		cur = unesc
	}
	return cur
}

func looksLikeURLCandidate(s string) bool {
	if len(s) < 7 || len(s) > 2048 {
		return false
	}
	if idx := strings.Index(s, "://"); idx >= 0 && idx <= 16 {
		return true
	}
	return strings.HasPrefix(s, "//")
}

// normalizeAndClassifyURLForSecVec uses yaklang's red-team URL parser (ParseStringToUrl)
// to strip user@host credential deception, resolve hex/decimal/octal/IPv6-mapped IPv4 hosts,
// detect Cloud IMDS or dangerous schemes, and grant Same-Origin URL Immunity to clean redirects.
func normalizeAndClassifyURLForSecVec(rawURL, reqHost string) (normalized string, sameOriginClean bool, deceptiveOrIMDS bool) {
	trim := strings.TrimSpace(rawURL)
	u := yakutils.ParseStringToUrl(trim)
	if u == nil {
		return trim, false, false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "", "http", "https":
	case "gopher", "dict", "file", "ldap", "ldaps", "rmi", "jndi", "jar", "netdoc", "phar", "expect", "tftp", "ftp":
		return trim, false, true
	default:
		return trim, false, true
	}

	hasUserDeception := u.User != nil && u.User.String() != ""
	if strings.Contains(trim, "@") {
		if schemeEnd := strings.Index(trim, "://"); schemeEnd >= 0 {
			rest := trim[schemeEnd+3:]
			slash := strings.IndexAny(rest, "/?#")
			authority := rest
			if slash >= 0 {
				authority = rest[:slash]
			}
			if strings.Contains(authority, "@") {
				hasUserDeception = true
			}
		}
	}

	hostOnly := u.Host
	portPart := ""
	if h, pPort, err := net.SplitHostPort(u.Host); err == nil {
		hostOnly = h
		portPart = pPort
	}
	hostClean := strings.ToLower(strings.Trim(hostOnly, "[]"))
	canonIP, wasObfuscatedIP := resolveObfuscatedIPv4(hostClean)
	if canonIP != "" {
		hostClean = canonIP
	}
	if containsCloudIMDSHost(hostClean) {
		deceptiveOrIMDS = true
	}
	if hasUserDeception || wasObfuscatedIP {
		deceptiveOrIMDS = true
	}

	// Rebuild normalized URL when user@host or obfuscated IP was unwrapped so SecVec sees canonical IP!
	if hasUserDeception || canonIP != "" {
		effScheme := scheme
		if effScheme == "" {
			effScheme = "http"
		}
		var b strings.Builder
		b.WriteString(effScheme)
		b.WriteString("://")
		b.WriteString(hostClean)
		if portPart != "" {
			b.WriteByte(':')
			b.WriteString(portPart)
		}
		if u.Path != "" {
			if u.Path[0] != '/' {
				b.WriteByte('/')
			}
			b.WriteString(u.Path)
		} else {
			b.WriteByte('/')
		}
		if u.RawQuery != "" {
			b.WriteByte('?')
			b.WriteString(u.RawQuery)
		}
		normalized = b.String()
	} else {
		normalized = trim
	}

	// Same-Origin URL Immunity: clean http(s) redirect targeting the exact current site Host
	if !deceptiveOrIMDS && reqHost != "" && hostClean == reqHost && (scheme == "http" || scheme == "https") {
		if !strings.Contains(trim, "..") && !strings.Contains(trim, "${") && !strings.Contains(trim, "{{") &&
			!strings.ContainsAny(trim, "<>'\"`();|\\\x00\r\n") {
			return normalized, true, false
		}
	}
	return normalized, false, deceptiveOrIMDS
}

// resolveObfuscatedIPv4 converts hex (`0xa9fea9fe`), decimal integer (`2852039166`),
// octal (`0251.0376.0251.0376`), shorthand (`127.1`), and IPv4-mapped IPv6 (`::ffff:169.254.169.254`)
// into canonical dotted-decimal IPv4, reporting whether non-standard IP obfuscation was used.
func resolveObfuscatedIPv4(host string) (canonical string, obfuscated bool) {
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() {
			return addr.Unmap().String(), true
		}
		if addr.Is4() {
			return addr.String(), false
		}
		return "", false
	}
	// Single 32-bit hex (`0xa9fea9fe`) or decimal integer (`2852039166`) or `0`
	if !strings.Contains(host, ".") && !strings.Contains(host, ":") {
		if strings.HasPrefix(host, "0x") {
			if v, err := strconv.ParseUint(host[2:], 16, 32); err == nil {
				var ip4 [4]byte
				binary.BigEndian.PutUint32(ip4[:], uint32(v))
				return net.IP(ip4[:]).String(), true
			}
		}
		allDigits := true
		for i := 0; i < len(host); i++ {
			if host[i] < '0' || host[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			if host == "0" {
				return "0.0.0.0", true
			}
			if v, err := strconv.ParseUint(host, 10, 32); err == nil && v >= (1<<24) {
				var ip4 [4]byte
				binary.BigEndian.PutUint32(ip4[:], uint32(v))
				return net.IP(ip4[:]).String(), true
			}
		}
		return "", false
	}
	// Dotted octal/hex/shorthand IPv4 (`0251.0376.0251.0376`, `0xa9.0xfe.169.254`, `127.1`)
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return "", false
	}
	vals := make([]uint64, len(parts))
	hadRadixTrick := len(parts) != 4
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x"):
			hadRadixTrick = true
			v, err = strconv.ParseUint(part[2:], 16, 32)
		case len(part) > 1 && part[0] == '0':
			hadRadixTrick = true
			v, err = strconv.ParseUint(part[1:], 8, 32)
		default:
			v, err = strconv.ParseUint(part, 10, 32)
		}
		if err != nil {
			return "", false
		}
		vals[i] = v
	}
	if !hadRadixTrick {
		return "", false
	}
	var ipUint uint32
	switch len(vals) {
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return "", false
		}
		ipUint = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return "", false
		}
		ipUint = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return "", false
		}
		ipUint = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	var ip4 [4]byte
	binary.BigEndian.PutUint32(ip4[:], ipUint)
	return net.IP(ip4[:]).String(), true
}

func isSuspiciousDissectorKey(k string) bool {
	if k == "" {
		return false
	}
	if k[0] == '$' || k == "__proto__" || k == "__type" || k == "constructor" || k == "prototype" || k == "@type" {
		return true
	}
	if strings.ContainsAny(k, "<>'\"`${}();|\\ \t/%=") {
		return true
	}
	lk := strings.ToLower(k)
	return strings.Contains(lk, "union") || strings.Contains(lk, "select") || strings.Contains(lk, "..")
}

// shouldFastSkipCleanScalar implements tightened Gate-1 zero-allocation fast-skip on
// already-decoded values: skips numbers, booleans, null, UUIDs, exact 16/32/40/64-char
// hex hashes, and <=32B clean identifiers without encoding/serialization magic prefixes.
func shouldFastSkipCleanScalar(key, val string) bool {
	if isSuspiciousDissectorKey(key) || hasCatalogReference(val) {
		return false
	}
	n := len(val)
	if n == 0 {
		return true
	}
	switch val {
	case "true", "false", "null", "undefined", "none", "ok", "asc", "desc":
		return true
	}
	// Pure numeric (integer / float / negative) up to 32 chars
	if n <= 32 {
		isNum := true
		for i := 0; i < n; i++ {
			c := val[i]
			if !((c >= '0' && c <= '9') || (i == 0 && (c == '-' || c == '+')) || c == '.') {
				isNum = false
				break
			}
		}
		if isNum && !strings.Contains(val, "..") {
			return true
		}
	}
	// Standard 36-char UUID
	if n == 36 && val[8] == '-' && val[13] == '-' && val[18] == '-' && val[23] == '-' {
		isUUID := true
		for i := 0; i < 36; i++ {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			c := val[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				isUUID = false
				break
			}
		}
		if isUUID {
			return true
		}
	}
	// Exact standard hash lengths (16=64-bit traceId, 32=MD5, 40=SHA1, 64=SHA256)
	if n == 16 || n == 32 || n == 40 || n == 64 {
		allHex := true
		for i := 0; i < n; i++ {
			c := val[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex && !strings.HasPrefix(strings.ToLower(val), "aced0005") {
			return true
		}
	}
	// Preserve exact callback names for scoring alongside the other fields.
	// Ordinary identifiers that merely share a prefix can still be skipped.
	if n >= len("passthru") && n <= len("call_user_func_array") {
		switch strings.ToLower(val) {
		case "call_user_func", "call_user_func_array", "invokefunction", "create_function",
			"shell_exec", "passthru", "proc_open", "pcntl_exec":
			return false
		}
	}
	// Tightened <=32B clean ASCII identifier without Base64/serialization magic prefixes
	if n <= 32 {
		for _, magic := range []string{"eyJ", "rO0AB", "gASV", "PD9waHA", "TVqQ", "H4sI", "ACED", "aced"} {
			if strings.HasPrefix(val, magic) {
				return false
			}
		}
		for i := 0; i < n; i++ {
			c := val[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
			if !ok {
				return false
			}
		}
		return !strings.Contains(val, "..")
	}
	return false
}

var syntaxRiskWeightTable = func() [256]uint8 {
	var t [256]uint8
	for _, c := range []byte{'\'', '"', '`', '<', '>', '$', '{', '}', ';', '|'} {
		t[c] = 6
	}
	for _, c := range []byte{'(', ')', '\\', '%', '=', '&', '@', '!'} {
		t[c] = 3
	}
	for _, c := range []byte{'/', ':', '[', ']', '?'} {
		t[c] = 1
	}
	return t
}()

func computeSyntaxPreRisk(key, val string, loc secvec.ParamLocation) float32 {
	scanLen := len(val)
	if scanLen > 2048 {
		scanLen = 2048
	}
	var weightSum int
	hasQuote, hasAngle, hasDollarBrace, hasDotDot, hasScheme := false, false, false, false, false
	for i := 0; i < scanLen; i++ {
		c := val[i]
		w := int(syntaxRiskWeightTable[c])
		weightSum += w
		switch c {
		case '\'', '"', '`':
			hasQuote = true
		case '<', '>':
			hasAngle = true
		case '$':
			if i+1 < scanLen && (val[i+1] == '{' || val[i+1] == '(') {
				hasDollarBrace = true
			}
		case '{':
			if i+1 < scanLen && val[i+1] == '{' {
				hasDollarBrace = true
			}
		case '.':
			if i+1 < scanLen && val[i+1] == '.' {
				hasDotDot = true
			}
		case ':':
			if i+2 < scanLen && val[i+1] == '/' && val[i+2] == '/' {
				hasScheme = true
			}
		}
	}
	density := float32(weightSum) / float32(max(8, min(scanLen, 128)))
	score := density * 4.0
	if hasDollarBrace {
		score += 6.0
	}
	if hasQuote {
		score += 2.5
	}
	if hasAngle {
		score += 2.5
	}
	if hasDotDot {
		score += 3.5
	}
	if hasScheme {
		score += 2.5
	}
	switch loc {
	case secvec.LocPath, secvec.LocQuery:
		score += 0.6
	case secvec.LocBody:
		score += 0.4
	}
	if kl := strings.ToLower(key); kl == "url" || kl == "uri" || kl == "target" || kl == "callback" || kl == "webhook" || kl == "cmd" || kl == "exec" || kl == "sql" || kl == "query" || kl == "template" || kl == "file" || kl == "path" {
		score += 1.2
	}
	return score
}

// extractHotspotWindow256 locates the 256-byte window with maximum attack-symbol weight
// inside a >512B parameter in O(N) time and trims surrounding natural-prose padding around
// the risk cluster, countering WAF-A-MoLE benign prose wrapping.
func extractHotspotWindow256(s string) (slice string, weightSum int) {
	n := len(s)
	if n <= hotspotWindowBytes {
		return s, 0
	}
	if n > 64<<10 {
		n = 64 << 10
	}
	winSum := 0
	for i := 0; i < hotspotWindowBytes; i++ {
		winSum += int(syntaxRiskWeightTable[s[i]])
	}
	bestSum := winSum
	bestStart := 0
	for i := hotspotWindowBytes; i < n; i++ {
		winSum += int(syntaxRiskWeightTable[s[i]]) - int(syntaxRiskWeightTable[s[i-hotspotWindowBytes]])
		if winSum > bestSum {
			bestSum = winSum
			bestStart = i - hotspotWindowBytes + 1
		}
	}
	end := min(len(s), bestStart+hotspotWindowBytes)
	// Tighten around the active risk cluster [firstRisk-24 .. lastRisk+56] so surrounding prose doesn't dilute Stage-2
	firstRisk, lastRisk := -1, -1
	for i := bestStart; i < end; i++ {
		if syntaxRiskWeightTable[s[i]] >= 2 {
			if firstRisk < 0 {
				firstRisk = i
			}
			lastRisk = i
		}
	}
	if firstRisk >= 0 && lastRisk >= firstRisk {
		bestStart = max(bestStart, firstRisk-24)
		end = min(len(s), max(bestStart+64, lastRisk+56))
	}
	// Align UTF-8 rune boundaries cleanly so multi-byte CJK characters aren't split mid-rune
	for bestStart > 0 && (s[bestStart]&0xc0) == 0x80 {
		bestStart--
	}
	for end < len(s) && (s[end]&0xc0) == 0x80 {
		end++
	}
	return strings.TrimSpace(s[bestStart:end]), bestSum
}

func looksLikeStructuredOrPrintableText(trim []byte) bool {
	if len(trim) == 0 {
		return false
	}
	c := trim[0]
	if c == '{' || c == '[' || c == '<' {
		return isMostlyPrintableUTF8(trim[:min(len(trim), 256)])
	}
	return isMostlyPrintableUTF8(trim[:min(len(trim), 256)])
}

func isMostlyPrintableUTF8(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c == 0x00 {
			return false
		}
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	return printable*10 >= len(b)*9
}

// buildContextHeaderWireForSecVec constructs a zero-body header-only HTTP/1.1 wire packet
// so secvec.DissectHTTP computes the 40-dim HTTP context block [88..127] with 0 redundant
// parameter embeddings while evaluateDissectedCandidates embeds at most K <= 16 exact decoded slots.
func buildContextHeaderWireForSecVec(
	method, rawPath, host string,
	contextHdrs [][2]string,
	ctSpoofed, dupJSONKeys bool,
) []byte {
	if method == "" {
		method = http.MethodGet
	}
	if rawPath == "" {
		rawPath = "/"
	}
	var out bytes.Buffer
	out.Grow(384)
	out.WriteString(method)
	out.WriteByte(' ')
	out.WriteString(sanitizeHeaderLine(rawPath))
	out.WriteString(" HTTP/1.1\r\n")
	if host != "" {
		out.WriteString("Host: ")
		out.WriteString(sanitizeHeaderLine(host))
		out.WriteString("\r\n")
	}
	for _, kv := range contextHdrs {
		if strings.EqualFold(kv[0], "Host") {
			continue
		}
		out.WriteString(sanitizeHeaderToken(kv[0]))
		out.WriteString(": ")
		out.WriteString(sanitizeHeaderLine(kv[1]))
		out.WriteString("\r\n")
	}
	if ctSpoofed || dupJSONKeys {
		out.WriteString("X-Original-URL: /protocol-differential\r\n")
	}
	out.WriteString("\r\n")
	return out.Bytes()
}

func buildStage3PendingReqWire(contextWire []byte, topCand *dissectedCandidate) []byte {
	if topCand == nil || topCand.value == "" || len(contextWire) < 4 {
		return contextWire
	}
	val := topCand.value
	if len(val) > 1024 {
		val = val[:1024]
	}
	encoded, _ := jsonMarshalSimpleKV(topCand.name, val)
	head := bytes.TrimSuffix(contextWire, []byte("\r\n\r\n"))
	if len(head) == len(contextWire) {
		head = bytes.TrimSuffix(contextWire, []byte("\n\n"))
	}
	var out bytes.Buffer
	out.Grow(len(head) + len(encoded) + 96)
	out.Write(head)
	out.WriteString("\r\nContent-Type: application/json\r\nContent-Length: ")
	out.WriteString(strconv.Itoa(len(encoded)))
	out.WriteString("\r\n\r\n")
	out.Write(encoded)
	return out.Bytes()
}

func jsonMarshalSimpleKV(k, v string) ([]byte, error) {
	if k == "" {
		k = "param"
	}
	var b bytes.Buffer
	b.Grow(len(k) + len(v) + 16)
	b.WriteString(`{"`)
	writeJSONEscaped(&b, k)
	b.WriteString(`":"`)
	writeJSONEscaped(&b, v)
	b.WriteString(`"}`)
	return b.Bytes(), nil
}

func writeJSONEscaped(b *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				const hex = "0123456789abcdef"
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0x0f])
			} else {
				b.WriteByte(c)
			}
		}
	}
}

func encodeSecVecParamLoc(loc secvec.ParamLocation) float32 {
	switch loc {
	case secvec.LocPath:
		return 0.20
	case secvec.LocQuery:
		return 0.40
	case secvec.LocBody:
		return 0.60
	case secvec.LocHeader:
		return 0.80
	case secvec.LocCookie:
		return 1.00
	default:
		return 0.00
	}
}

func maxOwnAttackPrimitive(p2 *secvec.PVec2x) float32 {
	var own float32
	for d := 24; d < 40; d++ {
		if p2[d] > own {
			own = p2[d]
		}
	}
	if p2[secvec.DimReconScannerSignal] > own {
		own = p2[secvec.DimReconScannerSignal]
	}
	if p2[secvec.DimEvasionUnicodeSplit] > own {
		own = p2[secvec.DimEvasionUnicodeSplit]
	}
	for d := 64; d < 76; d++ {
		if p2[d] > own {
			own = p2[d]
		}
	}
	for d := secvec.Dim2xSubOpenRedirect; d <= secvec.Dim2xSubURLAuthorityRisk; d++ {
		if p2[d] > own {
			own = p2[d]
		}
	}
	return own
}

func sanitizeHeaderToken(s string) string {
	if s == "" {
		return "Param"
	}
	var b strings.Builder
	b.Grow(min(len(s), 48))
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "Param"
	}
	return b.String()
}

func sanitizeHeaderLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\x00") {
		return s
	}
	r := strings.NewReplacer("\r", "%0D", "\n", "%0A", "\x00", "%00")
	return r.Replace(s)
}
