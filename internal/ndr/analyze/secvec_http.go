package analyze

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yaklang/shark"

	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/policy"
)

// SecVecHTTPAnalyzer evaluates Shark-decoded HTTP requests from passive capture
// or PCAP replay using FireBreak's local SecVec semantic HTTP engine. It yields
// immediately on ErrSecVecBusy so online WAF traffic always takes priority.
type SecVecHTTPAnalyzer struct {
	enabled        atomic.Bool
	liveSampleMs   int64
	nextLiveSample atomic.Int64

	evaluated atomic.Uint64
	emitted   atomic.Uint64
	skipped   atomic.Uint64
	failures  atomic.Uint64
}

func NewSecVecHTTPAnalyzer(liveSampleInterval time.Duration) *SecVecHTTPAnalyzer {
	a := &SecVecHTTPAnalyzer{
		liveSampleMs: liveSampleInterval.Milliseconds(),
	}
	a.enabled.Store(true)
	return a
}

func (a *SecVecHTTPAnalyzer) SetEnabled(v bool) { a.enabled.Store(v) }
func (a *SecVecHTTPAnalyzer) Enabled() bool     { return a.enabled.Load() }

func (a *SecVecHTTPAnalyzer) ID() string        { return model.DetectorSecVec }
func (a *SecVecHTTPAnalyzer) Scopes() ScopeMask { return ScopeProtocolEvent }

func (a *SecVecHTTPAnalyzer) AnalyzeFlow(_ context.Context, _ string, _ *shark.FlowRecord) ([]Signal, error) {
	return nil, nil
}

func (a *SecVecHTTPAnalyzer) OnTick(_ context.Context, _ time.Time) ([]Signal, error) {
	return nil, nil
}

func (a *SecVecHTTPAnalyzer) Close() error { return nil }

func (a *SecVecHTTPAnalyzer) Stats() AnalyzerStats {
	return AnalyzerStats{
		ID:        a.ID(),
		Scopes:    uint8(a.Scopes()),
		Evaluated: a.evaluated.Load(),
		Emitted:   a.emitted.Load(),
		Skipped:   a.skipped.Load(),
		Errors:    a.failures.Load(),
	}
}

type secvecEvidence struct {
	Version         string  `json:"version"`
	Capture         string  `json:"capture"`
	RiskScore       float64 `json:"riskScore"`
	Family          string  `json:"family,omitempty"`
	Attribution     string  `json:"attribution,omitempty"`
	FieldLocation   string  `json:"fieldLocation,omitempty"`
	Chain           string  `json:"chain,omitempty"`
	WouldBlock      bool    `json:"wouldBlock"`
	ReviewSuggested bool    `json:"reviewSuggested"`
	ProtocolAnomaly bool    `json:"protocolAnomaly,omitempty"`
	InputBytes      int     `json:"inputBytes"`
}

func (a *SecVecHTTPAnalyzer) AnalyzeProtocolEvent(_ context.Context, sourceID string, ev *shark.Event) ([]Signal, error) {
	if !a.enabled.Load() || !policy.SecVecHTTPEnabled || ev == nil {
		return nil, nil
	}
	proto := strings.ToLower(strings.TrimSpace(ev.Protocol))
	if proto != "http" && proto != "http1" {
		return nil, nil
	}
	raw := bytes.TrimLeft(ev.Raw, "\r\n")
	if len(raw) == 0 || len(raw) > policy.SecVecMaxPacket || !looksLikeHTTPRequest(raw) {
		return nil, nil
	}

	// Rate-limit live passive sampling to avoid saturating CPU under HTTP floods;
	// offline PCAP jobs evaluate deterministically without wall-clock throttling.
	if (sourceID == "" || sourceID == model.LiveSourceID) && a.liveSampleMs > 0 {
		nowMs := time.Now().UnixMilli()
		prev := a.nextLiveSample.Load()
		if nowMs < prev || !a.nextLiveSample.CompareAndSwap(prev, nowMs+a.liveSampleMs) {
			a.skipped.Add(1)
			return nil, nil
		}
	}

	capState := policy.CaptureComplete
	if strings.EqualFold(ev.Completeness, "incomplete") {
		capState = policy.CapturePartial
	}

	obs, _, err := policy.InspectSecVecHTTP(raw, capState, true)
	if err != nil {
		if errors.Is(err, policy.ErrSecVecBusy) {
			a.skipped.Add(1)
			return nil, nil
		}
		a.failures.Add(1)
		return nil, nil
	}
	a.evaluated.Add(1)
	if obs == nil {
		return nil, nil
	}

	isBlock := obs.Recommend.Block
	isAlert := isBlock || obs.Recommend.Alert || obs.Result.Alert
	if !isAlert {
		return nil, nil
	}

	sev := model.SeverityHigh
	if isBlock && obs.Result.RiskScore >= 0.90 {
		sev = model.SeverityCritical
	} else if !isBlock && obs.Result.RiskScore < 0.70 {
		sev = model.SeverityMedium
	}

	family := strings.TrimSpace(obs.Result.Family)
	attr := strings.TrimSpace(obs.Result.Attribution)
	category := family
	if category == "" {
		category = "Web 语义攻击载荷"
	}
	title := "旁路 HTTP 语义检测：" + category
	if attr != "" && attr != category {
		title += " (" + attr + ")"
	}

	fieldLoc := ""
	if obs.Result.Evidence.Field != nil {
		fieldLoc = string(obs.Result.Evidence.Field.Location)
	}

	ruleKey := "http"
	if family != "" {
		ruleKey = strings.ToLower(strings.ReplaceAll(family, " ", "_"))
	}
	ruleID := "secvec:" + ruleKey

	srcIP, srcPort := SplitEndpoint(ev.Source)
	dstIP, dstPort := SplitEndpoint(ev.Destination)
	transport := strings.ToLower(strings.TrimSpace(ev.Transport))
	if transport == "" {
		transport = "tcp"
	}
	cid := ComputeCommunityID(transport, srcIP, dstIP, srcPort, dstPort)

	evJSON, _ := json.Marshal(secvecEvidence{
		Version:         obs.Version,
		Capture:         string(obs.Capture),
		RiskScore:       obs.Result.RiskScore,
		Family:          family,
		Attribution:     attr,
		FieldLocation:   fieldLoc,
		Chain:           obs.Result.Evidence.Chain,
		WouldBlock:      isBlock,
		ReviewSuggested: obs.Recommend.Review,
		ProtocolAnomaly: obs.Result.ProtocolAnomaly,
		InputBytes:      len(raw),
	})

	reqLine := firstLinePreview(raw, 120)
	summary := fmt.Sprintf("%s · 风险分 %.2f", reqLine, obs.Result.RiskScore)
	if fieldLoc != "" {
		summary += " · 命中位置 " + fieldLoc
	}

	conf := float32(obs.Result.RiskScore)
	if conf <= 0 || conf > 1 {
		conf = 0.85
	}

	a.emitted.Add(1)
	return []Signal{{
		Detector:    model.DetectorSecVec,
		RuleID:      ruleID,
		RuleRev:     1,
		Title:       title,
		Category:    category,
		ClassType:   attr,
		Severity:    sev,
		Confidence:  conf,
		SourceID:    sourceID,
		CommunityID: cid,
		Transport:   transport,
		AppProtocol: "http",
		SrcIP:       srcIP,
		SrcPort:     srcPort,
		DstIP:       dstIP,
		DstPort:     dstPort,
		TargetIP:    dstIP,
		OccurredAt:  ev.Timestamp,
		Summary:     summary,
		Evidence:    evJSON,
	}}, nil
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
	[]byte("PROPFIND "),
}

func looksLikeHTTPRequest(raw []byte) bool {
	if bytes.HasPrefix(raw, []byte("HTTP/")) {
		return false
	}
	for _, prefix := range httpMethodPrefixes {
		if bytes.HasPrefix(raw, prefix) {
			return true
		}
	}
	lineEnd := bytes.IndexByte(raw, '\n')
	if lineEnd <= 0 || lineEnd > 8192 {
		return false
	}
	line := bytes.TrimRight(raw[:lineEnd], "\r")
	return bytes.Contains(line, []byte(" HTTP/1."))
}

func firstLinePreview(raw []byte, maxLen int) string {
	end := bytes.IndexAny(raw, "\r\n")
	line := raw
	if end >= 0 {
		line = raw[:end]
	}
	s := strings.TrimSpace(string(line))
	if r := []rune(s); len(r) > maxLen {
		return string(r[:maxLen-1]) + "…"
	}
	return s
}
