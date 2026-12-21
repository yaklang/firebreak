package policy

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yaklang/firebreak/firetpl"
	"github.com/yaklang/minirehs"
)

var evidenceGzipPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

const (
	EvidenceSchemaV1          = "fb-evidence/v1"
	MaxHTTPEvidenceCompressed = 64 << 10  // 64 KiB max compressed evidence blob
	MaxHTTPEvidenceExpanded   = 256 << 10 // 256 KiB max uncompressed JSON
	MaxEvidenceBodyBytes      = 32 << 10  // 32 KiB per HTTP body snapshot
	MaxEvidenceHeaders        = 128
	MaxEvidenceClauses        = 32
)

type EvidenceConfig struct {
	Disabled             bool   `json:"disabled,omitempty"`
	RedactMode           string `json:"redactMode,omitempty"` // mask (default) | hash | none
	MaxRequestBodyBytes  int    `json:"maxRequestBodyBytes,omitempty"`
	MaxResponseBodyBytes int    `json:"maxResponseBodyBytes,omitempty"`
}

type EvidenceSite struct {
	ID             string `json:"id,omitempty"`
	Host           string `json:"host,omitempty"`
	Upstream       string `json:"upstream,omitempty"`
	ProtectionMode string `json:"protection_mode,omitempty"`
}

type EvidenceClient struct {
	IP         string `json:"ip,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
}

type EvidenceHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type EvidenceHTTPRequest struct {
	Method         string           `json:"method"`
	Proto          string           `json:"proto,omitempty"`
	RawURI         string           `json:"raw_uri"`
	Host           string           `json:"host,omitempty"`
	Headers        []EvidenceHeader `json:"headers,omitempty"`
	BodyEncoding   string           `json:"body_encoding,omitempty"`
	Body           string           `json:"body,omitempty"`
	BodyTotalBytes int              `json:"body_total_bytes"`
	BodyTruncated  bool             `json:"body_truncated,omitempty"`
	WireRawPreview string           `json:"wire_raw_preview,omitempty"`
}

type EvidenceHTTPResponse struct {
	Present         bool             `json:"present"`
	Source          string           `json:"source,omitempty"` // origin | waf
	StatusCode      int              `json:"status_code,omitempty"`
	Proto           string           `json:"proto,omitempty"`
	LatencyMS       int              `json:"latency_ms,omitempty"`
	Headers         []EvidenceHeader `json:"headers,omitempty"`
	BodyEncoding    string           `json:"body_encoding,omitempty"`
	Body            string           `json:"body,omitempty"`
	BodyTotalBytes  int              `json:"body_total_bytes,omitempty"`
	BodyTruncated   bool             `json:"body_truncated,omitempty"`
	RewrittenByWAF  bool             `json:"rewritten_by_waf,omitempty"`
	FinalStatusCode int              `json:"final_status_code,omitempty"`
}

type EvidenceFastPatternHit struct {
	Channel string `json:"channel"`
	Pattern string `json:"pattern"`
	Part    string `json:"part,omitempty"`
	Offset  int    `json:"offset"`
}

type EvidenceMatchedClause struct {
	Channel     string `json:"channel"`
	Name        string `json:"name,omitempty"`
	Type        string `json:"type"`
	Part        string `json:"part,omitempty"`
	Pattern     string `json:"pattern"`
	Snippet     string `json:"snippet,omitempty"`
	OffsetStart int    `json:"offset_start"`
	OffsetEnd   int    `json:"offset_end"`
}

type EvidenceSuricataDetails struct {
	SID           int    `json:"sid,omitempty"`
	Rev           int    `json:"rev,omitempty"`
	GID           int    `json:"gid,omitempty"`
	Msg           string `json:"msg,omitempty"`
	ClassType     string `json:"classtype,omitempty"`
	FastPattern   string `json:"fast_pattern,omitempty"`
	MatchedBuffer string `json:"matched_buffer,omitempty"`
}

type EvidenceFrequencySnapshot struct {
	Enabled       bool   `json:"enabled"`
	KeyHash       string `json:"key_hash,omitempty"`
	Hits          int    `json:"hits"`
	WindowSeconds int    `json:"window_seconds"`
	Threshold     int    `json:"threshold,omitempty"`
	UniquePaths   int    `json:"unique_paths,omitempty"`
	RatePerSecond int    `json:"rate_per_second,omitempty"`
}

type EvidenceMatchForensics struct {
	Engine            string                     `json:"engine"`
	RuleID            string                     `json:"rule_id"`
	Revision          int                        `json:"revision"`
	Phase             string                     `json:"phase"`
	Decision          string                     `json:"decision"`
	WouldDecision     string                     `json:"would_decision,omitempty"`
	FastPatternHits   []EvidenceFastPatternHit   `json:"fast_pattern_hits,omitempty"`
	TransformsApplied []string                   `json:"transforms_applied,omitempty"`
	MatchedClauses    []EvidenceMatchedClause    `json:"matched_clauses,omitempty"`
	SuricataDetails   *EvidenceSuricataDetails   `json:"suricata_details,omitempty"`
	ExtractedVars     map[string]string          `json:"extracted_vars,omitempty"`
	FrequencySnapshot *EvidenceFrequencySnapshot `json:"frequency_snapshot,omitempty"`
}

type EvidenceRedactionInfo struct {
	Policy         string   `json:"policy"` // mask | hash | none
	RedactedFields []string `json:"redacted_fields,omitempty"`
}

type HTTPEvidence struct {
	Schema         string                 `json:"schema"`
	CapturedAt     time.Time              `json:"captured_at"`
	TraceID        string                 `json:"trace_id"`
	Site           EvidenceSite           `json:"site"`
	Client         EvidenceClient         `json:"client"`
	HTTPRequest    EvidenceHTTPRequest    `json:"http_request"`
	HTTPResponse   EvidenceHTTPResponse   `json:"http_response"`
	MatchForensics EvidenceMatchForensics `json:"match_forensics"`
	Redaction      EvidenceRedactionInfo  `json:"redaction"`
}

var sensitiveHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"x-firebreak-token":   true,
}

var (
	jsonSecretFieldRe = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|client_secret|private_key)"\s*:\s*")([^"]+)(")`)
	formSecretFieldRe = regexp.MustCompile(`(?i)((?:^|&)(?:password|passwd|pwd|secret|api_?key|token|access_token)=)([^&\s]+)`)

	secretGateOnce sync.Once
	secretGateDB   minirehs.Database
	secretGatePool *firetpl.ScratchPool
)

func initSecretGateDB() {
	keywords := []string{"password", "passwd", "pwd", "secret", "apikey", "api_key", "token", "private_key"}
	pats := make([]minirehs.Pattern, len(keywords))
	for i, kw := range keywords {
		pats[i] = minirehs.Pattern{
			ID:    minirehs.PatternID(i),
			Expr:  kw,
			Flags: minirehs.FlagCaseless | minirehs.FlagDotAll,
		}
	}
	if db, err := minirehs.Compile(
		pats,
		minirehs.WithBackend(minirehs.BackendMVS),
		minirehs.WithReportLocation(false),
		minirehs.WithMinLiteralLen(3),
	); err == nil {
		secretGateDB = db
		secretGatePool = firetpl.NewScratchPool(db)
	}
}

func bodyMayContainSecretField(body string) bool {
	if len(body) < 4 {
		return false
	}
	secretGateOnce.Do(initSecretGateDB)
	if secretGateDB == nil || secretGatePool == nil {
		return true
	}
	sc, err := secretGatePool.Get()
	if err != nil || sc == nil {
		return true
	}
	defer secretGatePool.Put(sc)

	hit := false
	_ = secretGateDB.Scan([]byte(body), sc, func(_ minirehs.Match) bool {
		hit = true
		return false // early stop on first secret keyword
	})
	return hit
}

func replaceSinglePassSubmatch(re *regexp.Regexp, body, mode string, hasTrailingGroup bool) (string, bool) {
	idxs := re.FindAllStringSubmatchIndex(body, -1)
	if len(idxs) == 0 {
		return body, false
	}
	var b strings.Builder
	b.Grow(len(body) + len(idxs)*16)
	cursor := 0
	changed := false
	for _, loc := range idxs {
		need := 6
		if hasTrailingGroup {
			need = 8
		}
		if len(loc) < need || loc[0] < cursor || loc[4] < 0 {
			continue
		}
		b.WriteString(body[cursor:loc[0]])
		b.WriteString(body[loc[2]:loc[3]])
		b.WriteString(redactSecretValue(body[loc[4]:loc[5]], mode))
		if hasTrailingGroup {
			b.WriteString(body[loc[6]:loc[7]])
		}
		cursor = loc[1]
		changed = true
	}
	if !changed {
		return body, false
	}
	b.WriteString(body[cursor:])
	return b.String(), true
}

func redactSecretValue(raw, mode string) string {
	if mode == "none" {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	digest := hex.EncodeToString(sum[:4])
	if mode == "hash" {
		return fmt.Sprintf("[HASH:sha256:%s]", digest)
	}
	prefix := ""
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 4 {
		// Preserve scheme prefix like "Bearer " where applicable, otherwise first 4 chars.
		if idx := strings.IndexByte(trimmed, ' '); idx > 0 && idx <= 10 && len(trimmed) > idx+5 {
			prefix = trimmed[:idx+1+min(4, len(trimmed)-idx-1)]
		} else {
			prefix = trimmed[:4]
		}
	}
	return fmt.Sprintf("%s[MASKED:sha256:%s]", prefix, digest)
}

// RedactHTTPEvidence scrubs credential headers & password/token body keys
// according to mode ("mask" default, "hash", or "none") while preserving hash tags
// so operators and AI reviewers can correlate identical tokens without leaking plaintext.
func RedactHTTPEvidence(ev *HTTPEvidence, mode string) {
	if ev == nil {
		return
	}
	switch mode {
	case "none", "hash", "mask":
	default:
		mode = "mask"
	}
	ev.Redaction = EvidenceRedactionInfo{Policy: mode}
	if mode == "none" {
		return
	}
	var fields []string
	redactHeaders := func(prefix string, headers []EvidenceHeader) {
		for i := range headers {
			nameLower := strings.ToLower(strings.TrimSpace(headers[i].Name))
			if sensitiveHeaderNames[nameLower] && headers[i].Value != "" {
				headers[i].Value = redactSecretValue(headers[i].Value, mode)
				fields = append(fields, prefix+"."+headers[i].Name)
			}
		}
	}
	redactHeaders("request.header", ev.HTTPRequest.Headers)
	redactHeaders("response.header", ev.HTTPResponse.Headers)

	redactBody := func(prefix string, body string) (string, bool) {
		if !bodyMayContainSecretField(body) {
			return body, false
		}
		next, ch1 := replaceSinglePassSubmatch(jsonSecretFieldRe, body, mode, true)
		next, ch2 := replaceSinglePassSubmatch(formSecretFieldRe, next, mode, false)
		changed := ch1 || ch2
		if changed {
			fields = append(fields, prefix+".credentials")
		}
		return next, changed
	}

	if b, ch := redactBody("request.body", ev.HTTPRequest.Body); ch {
		ev.HTTPRequest.Body = b
	}
	if ev.HTTPResponse.Present {
		if b, ch := redactBody("response.body", ev.HTTPResponse.Body); ch {
			ev.HTTPResponse.Body = b
		}
	}
	if ev.HTTPRequest.WireRawPreview != "" {
		if b, ch := redactBody("request.wire", ev.HTTPRequest.WireRawPreview); ch {
			ev.HTTPRequest.WireRawPreview = b
		}
	}
	ev.Redaction.RedactedFields = fields
}

// RedactTextSnippet scrubs credentials/secrets from a short parameter excerpt
// according to mode ("mask" default, "hash", or "none") and truncates safely on
// a UTF-8 rune boundary to at most maxBytes.
func RedactTextSnippet(raw, paramName, mode string, maxBytes int) string {
	s := strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	if s == "" {
		return ""
	}
	switch mode {
	case "none", "hash", "mask":
	default:
		mode = "mask"
	}
	if mode != "none" {
		nameLower := strings.ToLower(strings.TrimSpace(paramName))
		if sensitiveHeaderNames[nameLower] || strings.Contains(nameLower, "password") || strings.Contains(nameLower, "passwd") || strings.Contains(nameLower, "secret") || strings.Contains(nameLower, "token") || strings.Contains(nameLower, "apikey") || strings.Contains(nameLower, "api_key") {
			s = redactSecretValue(s, mode)
		} else if bodyMayContainSecretField(s) {
			s, _ = replaceSinglePassSubmatch(jsonSecretFieldRe, s, mode, true)
			s, _ = replaceSinglePassSubmatch(formSecretFieldRe, s, mode, false)
		}
	}
	if maxBytes <= 0 {
		maxBytes = 160
	}
	if len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return strings.TrimSpace(s)
}

// SanitizeEvidenceBodyString encodes an arbitrary captured byte slice into bounded UTF-8 text or hex fallback.
func SanitizeEvidenceBodyString(data []byte, limit int) (text, encoding string, total int, truncated bool) {
	total = len(data)
	if limit <= 0 || limit > MaxEvidenceBodyBytes {
		limit = MaxEvidenceBodyBytes
	}
	if len(data) > limit {
		data = data[:limit]
		truncated = true
	}
	if len(data) == 0 {
		return "", "utf-8", 0, false
	}
	if utf8.Valid(data) {
		return string(data), "utf-8", total, truncated
	}
	return hex.EncodeToString(data), "hex", total, truncated
}

// EncodeHTTPEvidence bounds, redacts (if unset), marshals, and gzips an HTTPEvidence record,
// automatically trimming oversized body fields so it never exceeds telemetry storage budgets.
func EncodeHTTPEvidence(ev *HTTPEvidence) ([]byte, error) {
	if ev == nil {
		return nil, errors.New("nil HTTPEvidence")
	}
	if ev.Schema == "" {
		ev.Schema = EvidenceSchemaV1
	}
	if ev.Redaction.Policy == "" {
		RedactHTTPEvidence(ev, "mask")
	}
	if len(ev.HTTPRequest.Headers) > MaxEvidenceHeaders {
		ev.HTTPRequest.Headers = ev.HTTPRequest.Headers[:MaxEvidenceHeaders]
	}
	if len(ev.HTTPResponse.Headers) > MaxEvidenceHeaders {
		ev.HTTPResponse.Headers = ev.HTTPResponse.Headers[:MaxEvidenceHeaders]
	}
	if len(ev.MatchForensics.MatchedClauses) > MaxEvidenceClauses {
		ev.MatchForensics.MatchedClauses = ev.MatchForensics.MatchedClauses[:MaxEvidenceClauses]
	}

	trimStep := func(capBytes int) {
		if len(ev.HTTPRequest.Body) > capBytes {
			ev.HTTPRequest.Body = ev.HTTPRequest.Body[:capBytes]
			ev.HTTPRequest.BodyTruncated = true
		}
		if len(ev.HTTPResponse.Body) > capBytes {
			ev.HTTPResponse.Body = ev.HTTPResponse.Body[:capBytes]
			ev.HTTPResponse.BodyTruncated = true
		}
		if len(ev.HTTPRequest.WireRawPreview) > capBytes {
			ev.HTTPRequest.WireRawPreview = ev.HTTPRequest.WireRawPreview[:capBytes]
		}
	}

	for _, capBytes := range []int{MaxEvidenceBodyBytes, 8 << 10, 2 << 10, 512} {
		trimStep(capBytes)
		raw, err := json.Marshal(ev)
		if err != nil {
			return nil, err
		}
		if len(raw) > MaxHTTPEvidenceExpanded {
			continue
		}
		var buf bytes.Buffer
		gz := evidenceGzipPool.Get().(*gzip.Writer)
		gz.Reset(&buf)
		_, wErr := gz.Write(raw)
		cErr := gz.Close()
		gz.Reset(io.Discard)
		evidenceGzipPool.Put(gz)
		if wErr != nil {
			return nil, wErr
		}
		if cErr != nil {
			return nil, cErr
		}
		if buf.Len() <= MaxHTTPEvidenceCompressed {
			return buf.Bytes(), nil
		}
	}
	return nil, errors.New("HTTP evidence exceeds compressed size budget after trimming")
}

// ValidateHTTPEvidenceRaw enforces structural & cardinality bounds on decompressed fb-evidence/v1 JSON.
func ValidateHTTPEvidenceRaw(raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxHTTPEvidenceExpanded {
		return errors.New("HTTP evidence expanded size out of bounds")
	}
	var ev HTTPEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return errors.New("invalid HTTP evidence JSON")
	}
	if ev.Schema != EvidenceSchemaV1 {
		return errors.New("unsupported HTTP evidence schema")
	}
	if ev.MatchForensics.RuleID == "" || ev.MatchForensics.Engine == "" {
		return errors.New("missing forensic rule metadata in HTTP evidence")
	}
	if len(ev.HTTPRequest.Headers) > MaxEvidenceHeaders || len(ev.HTTPResponse.Headers) > MaxEvidenceHeaders {
		return errors.New("too many headers in HTTP evidence")
	}
	if len(ev.MatchForensics.MatchedClauses) > MaxEvidenceClauses {
		return errors.New("too many matched clauses in HTTP evidence")
	}
	return nil
}

// DecodeHTTPEvidence decompresses, validates, and unmarshals an fb-evidence/v1 gzip payload.
func DecodeHTTPEvidence(compressed []byte) (*HTTPEvidence, error) {
	if len(compressed) == 0 || len(compressed) > MaxHTTPEvidenceCompressed {
		return nil, errors.New("evidence compressed limit")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, MaxHTTPEvidenceExpanded+1))
	if err != nil {
		return nil, err
	}
	if err := ValidateHTTPEvidenceRaw(raw); err != nil {
		return nil, err
	}
	var ev HTTPEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

// ExportFirebreakDevSample produces a ready-to-run firebreakdev verification sample fixture
// containing the exact HTTP request and origin response (when captured) so AI/operators can
// verify false positives or rule fixes offline immediately.
func ExportFirebreakDevSample(ev *HTTPEvidence, sampleName string) map[string]any {
	if ev == nil {
		return nil
	}
	if sampleName == "" {
		sampleName = fmt.Sprintf("replay-%s", ev.TraceID)
		if len(sampleName) > 48 {
			sampleName = sampleName[:48]
		}
	}
	headers := map[string][]string{}
	for _, h := range ev.HTTPRequest.Headers {
		if strings.EqualFold(h.Name, "Host") {
			continue
		}
		headers[h.Name] = append(headers[h.Name], h.Value)
	}
	path := ev.HTTPRequest.RawURI
	if path == "" {
		path = "/"
	}
	reqObj := map[string]any{
		"ip":     ev.Client.IP,
		"host":   ev.HTTPRequest.Host,
		"path":   path,
		"method": ev.HTTPRequest.Method,
		"body":   ev.HTTPRequest.Body,
	}
	if len(headers) > 0 {
		reqObj["headers"] = headers
	}
	out := map[string]any{
		"name":          sampleName,
		"expectedMatch": true,
		"request":       reqObj,
	}
	if ev.HTTPResponse.Present && ev.HTTPResponse.StatusCode > 0 {
		respHeaders := map[string][]string{}
		for _, h := range ev.HTTPResponse.Headers {
			respHeaders[h.Name] = append(respHeaders[h.Name], h.Value)
		}
		respObj := map[string]any{
			"status":    ev.HTTPResponse.StatusCode,
			"latencyMs": ev.HTTPResponse.LatencyMS,
			"body":      ev.HTTPResponse.Body,
		}
		if len(respHeaders) > 0 {
			respObj["headers"] = respHeaders
		}
		out["response"] = respObj
	}
	return out
}
