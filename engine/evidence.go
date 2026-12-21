package engine

import (
	"bytes"
	"context"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/firebreak/firetpl"
	p "github.com/yaklang/firebreak/policy"
)

type requestContextKey struct{}

// PendingDualRule captures request-stage match state for a Dual (Request+Response)
// rule waiting on the origin response in ModifyResponse.
type PendingDualRule struct {
	RuleIndex         int
	RuleID            string
	Revision          int
	FastHit           *firetpl.FastPatternHit
	Clauses           []firetpl.MatchedClause
	ExtractedVars     map[string]string
	TransformsApplied []string
}

// PendingObserveMatch holds a request-stage alert/observe Match + HTTPEvidence
// waiting for optional origin response backfill before emission.
type PendingObserveMatch struct {
	Match    p.Match
	Evidence *p.HTTPEvidence
	Blocked  bool
	Observe  bool
}

// RequestContext is attached per-request by HTTP gateway / ExerciseHTTP so
// Serve (request phase) and InspectResponse (response phase) share dual-channel
// candidates and forensic capture state cleanly without extra locks or allocations.
type RequestContext struct {
	Whitelisted        bool
	StaticFastPath     bool
	BodyExcluded       bool
	ExpectResponseHook bool
	StartedAt          time.Time
	SiteID             string
	ProtectionMode     string
	Upstream           string
	TLSVersion         string
	OriginalProto      string
	Host               string
	ClientIP           string

	ReqSample         p.Sample
	ReqRawWire        []byte
	ReqBodyBytes      []byte
	ReqBodyTotalBytes int
	ReqBodyTruncated  bool
	Multipart         *firetpl.MultipartView

	PendingDual     []PendingDualRule
	PendingBackfill []PendingObserveMatch
	secvecPending   *secvecPendingReq
	Matched         atomic.Bool
	ReportedHit     atomic.Bool
	SecVecHit       atomic.Bool
	ReportedBlocked atomic.Bool
	mu              sync.Mutex
	flushed         bool
}

func requestStartedMs(rc *RequestContext) int64 {
	if rc == nil || rc.StartedAt.IsZero() {
		return 0
	}
	return rc.StartedAt.UnixMilli()
}

// AttachRequestContext embeds an initialized mutable RequestContext into ctx.
func AttachRequestContext(ctx context.Context, rc *RequestContext) context.Context {
	if rc == nil {
		rc = &RequestContext{}
	}
	if rc.StartedAt.IsZero() {
		rc.StartedAt = time.Now().UTC()
	}
	return context.WithValue(ctx, requestContextKey{}, rc)
}

func RequestContextFrom(ctx context.Context) *RequestContext {
	if ctx == nil {
		return nil
	}
	rc, _ := ctx.Value(requestContextKey{}).(*RequestContext)
	return rc
}

func snapshotHeadersToEvidence(h http.Header) []p.EvidenceHeader {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		if strings.EqualFold(k, "X-Firebreak-Real-IP") || strings.EqualFold(k, "X-Firebreak-Entry") || strings.EqualFold(k, "X-Firebreak-Proto") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]p.EvidenceHeader, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, p.EvidenceHeader{Name: k, Value: v})
			if len(out) >= p.MaxEvidenceHeaders {
				return out
			}
		}
	}
	return out
}

func BuildRequestEvidence(
	cfg p.EvidenceConfig,
	rc *RequestContext,
	r *http.Request,
	sample p.Sample,
	rawWire []byte,
	bodyBytes []byte,
	totalBody int,
	truncated bool,
	forensics p.EvidenceMatchForensics,
) *p.HTTPEvidence {
	if cfg.Disabled {
		return nil
	}
	bodyLimit := cfg.MaxRequestBodyBytes
	if bodyLimit <= 0 || bodyLimit > p.MaxEvidenceBodyBytes {
		bodyLimit = p.MaxEvidenceBodyBytes
	}
	bodyText, bodyEnc, _, bodyTrunc := p.SanitizeEvidenceBodyString(bodyBytes, bodyLimit)
	if truncated {
		bodyTrunc = true
	}
	rawPreview := ""
	if len(rawWire) > 0 {
		wireCap := min(len(rawWire), 16<<10)
		rawPreview = string(rawWire[:wireCap])
	} else if len(sample.RawRequest) > 0 {
		rawPreview = sample.RawRequest[:min(len(sample.RawRequest), 16<<10)]
	}

	reqProto := sample.Proto
	if rc != nil && rc.OriginalProto != "" {
		reqProto = rc.OriginalProto
	} else if detected := p.DetectHTTPProto(r); detected != "" {
		reqProto = detected
	}

	ev := &p.HTTPEvidence{
		Schema:     p.EvidenceSchemaV1,
		CapturedAt: time.Now().UTC(),
		Client: p.EvidenceClient{
			IP:        sample.IP,
			UserAgent: sample.UserAgent(),
		},
		HTTPRequest: p.EvidenceHTTPRequest{
			Method:         sample.Method,
			Proto:          reqProto,
			RawURI:         sample.Path,
			Host:           sample.Host,
			Headers:        snapshotHeadersToEvidence(r.Header),
			BodyEncoding:   bodyEnc,
			Body:           bodyText,
			BodyTotalBytes: totalBody,
			BodyTruncated:  bodyTrunc,
			WireRawPreview: rawPreview,
		},
		MatchForensics: forensics,
	}
	if rc != nil {
		ev.Site = p.EvidenceSite{
			ID:             rc.SiteID,
			Host:           rc.Host,
			Upstream:       rc.Upstream,
			ProtectionMode: rc.ProtectionMode,
		}
		ev.Client.TLSVersion = rc.TLSVersion
	} else {
		ev.Site = p.EvidenceSite{Host: sample.Host}
	}
	if r.RemoteAddr != "" {
		ev.Client.RemoteAddr = r.RemoteAddr
	}
	return ev
}

func AttachResponseToEvidence(
	ev *p.HTTPEvidence,
	cfg p.EvidenceConfig,
	resp *http.Response,
	bodyBytes []byte,
	totalBody int,
	truncated bool,
	latencyMS int,
	rewritten bool,
	finalStatus int,
) {
	if ev == nil || resp == nil {
		return
	}
	bodyLimit := cfg.MaxResponseBodyBytes
	if bodyLimit <= 0 || bodyLimit > p.MaxEvidenceBodyBytes {
		bodyLimit = p.MaxEvidenceBodyBytes
	}
	bodyText, bodyEnc, _, bodyTrunc := p.SanitizeEvidenceBodyString(bodyBytes, bodyLimit)
	if truncated {
		bodyTrunc = true
	}
	ev.HTTPResponse = p.EvidenceHTTPResponse{
		Present:         true,
		Source:          "origin",
		StatusCode:      resp.StatusCode,
		Proto:           resp.Proto,
		LatencyMS:       latencyMS,
		Headers:         snapshotHeadersToEvidence(resp.Header),
		BodyEncoding:    bodyEnc,
		Body:            bodyText,
		BodyTotalBytes:  totalBody,
		BodyTruncated:   bodyTrunc,
		RewrittenByWAF:  rewritten,
		FinalStatusCode: finalStatus,
	}
}

func finalizeEvidenceBlob(ev *p.HTTPEvidence, mode string) []byte {
	if ev == nil {
		return nil
	}
	p.RedactHTTPEvidence(ev, mode)
	encoded, err := p.EncodeHTTPEvidence(ev)
	if err != nil {
		return nil
	}
	return encoded
}

// FlushPendingEvidence ensures any observe/alert request-stage evidence that never
// reached ModifyResponse (for instance if upstream returned 502) is emitted cleanly.
func (e *Engine) FlushPendingEvidence(rc *RequestContext) {
	if e == nil || rc == nil {
		return
	}
	rc.mu.Lock()
	if rc.flushed || len(rc.PendingBackfill) == 0 {
		rc.flushed = true
		rc.mu.Unlock()
		return
	}
	pending := rc.PendingBackfill
	rc.PendingBackfill = nil
	rc.flushed = true
	rc.mu.Unlock()

	snap := e.snapshot.Load()
	redactMode := "mask"
	if snap != nil && snap.policy.Evidence.RedactMode != "" {
		redactMode = snap.policy.Evidence.RedactMode
	}
	for _, item := range pending {
		if item.Evidence != nil {
			item.Match.Evidence = finalizeEvidenceBlob(item.Evidence, redactMode)
			if len(item.Match.Evidence) > 0 {
				item.Match.EvidenceID = item.Match.ID
			}
		}
		e.recordEvent(item.Match, item.Blocked, item.Observe)
	}
}

var wireScanBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 4096))
	},
}

func acquireWireScanBuf() *bytes.Buffer {
	buf := wireScanBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func releaseWireScanBuf(buf *bytes.Buffer) {
	if buf != nil && buf.Cap() <= 128<<10 {
		wireScanBufPool.Put(buf)
	}
}

func buildRespWireScanBufPooled(resp *http.Response, bodyBytes []byte) *bytes.Buffer {
	buf := acquireWireScanBuf()
	if need := len(bodyBytes) + 256; buf.Cap() < need && need <= 256<<10 {
		buf.Grow(need)
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			buf.WriteString(k)
			buf.WriteString(": ")
			buf.WriteString(v)
			buf.WriteString("\r\n")
		}
	}
	buf.WriteString("\r\n")
	buf.Write(bodyBytes)
	return buf
}

func buildHeaderBlockString(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}
