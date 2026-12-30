// Package analyze defines the standardized pluggable Analyzer SPI for FireBreak
// NDR and ships the Phase 1 detectors (Suricata rule adapter and bypass HTTP
// SecVec semantic analyzer). Future heuristic, statistical baseline, and ML
// analyzers implement Analyzer without modifying capture, storage, or HTTP layers.
package analyze

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/firebreak/internal/ndr/model"
)

type ScopeMask uint8

const (
	ScopeFlow          ScopeMask = 1 << iota // Invoked when a connection closes with a FlowRecord
	ScopeProtocolEvent                       // Invoked on each Shark L7 ProtocolEvent
	ScopeTick                                // Invoked on periodic window ticks (for sliding-window heuristics / ML)
)

// Signal is the raw normalized threat observation emitted by any Analyzer.
type Signal struct {
	Detector    string          `json:"detector"`
	RuleID      string          `json:"ruleId"`
	RuleRev     int             `json:"ruleRev"`
	Title       string          `json:"title"`
	Category    string          `json:"category"`
	ClassType   string          `json:"classType,omitempty"`
	Severity    string          `json:"severity"`
	Confidence  float32         `json:"confidence"`
	SourceID    string          `json:"sourceId"`
	CommunityID string          `json:"communityId"`
	Transport   string          `json:"transport"`
	AppProtocol string          `json:"appProtocol"`
	SrcIP       string          `json:"srcIp"`
	SrcPort     uint16          `json:"srcPort"`
	DstIP       string          `json:"dstIp"`
	DstPort     uint16          `json:"dstPort"`
	TargetIP    string          `json:"targetIp,omitempty"`
	OccurredAt  time.Time       `json:"occurredAt"`
	Summary     string          `json:"summary"`
	Evidence    json.RawMessage `json:"evidence"`
}

type AnalyzerStats struct {
	ID        string `json:"id"`
	Scopes    uint8  `json:"scopes"`
	Evaluated uint64 `json:"evaluated"`
	Emitted   uint64 `json:"emitted"`
	Skipped   uint64 `json:"skipped"`
	Errors    uint64 `json:"errors"`
}

// Analyzer is the pluggable SPI contract for traffic threat analyzers.
type Analyzer interface {
	ID() string
	Scopes() ScopeMask
	AnalyzeFlow(ctx context.Context, sourceID string, flow *shark.FlowRecord) ([]Signal, error)
	AnalyzeProtocolEvent(ctx context.Context, sourceID string, ev *shark.Event) ([]Signal, error)
	OnTick(ctx context.Context, now time.Time) ([]Signal, error)
	Stats() AnalyzerStats
	Close() error
}

// SignalToAlert normalizes any Analyzer Signal into a database-ready
// DetectionAlert with a deterministic 60-second deduplication key.
func SignalToAlert(sig Signal) model.DetectionAlert {
	ts := sig.OccurredAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ns := ts.UTC().UnixNano()
	windowBucket := ns / int64(time.Minute)

	srcID := strings.TrimSpace(sig.SourceID)
	if srcID == "" {
		srcID = model.LiveSourceID
	}
	sev := model.NormalizeSeverity(sig.Severity)
	appProto := strings.ToLower(strings.TrimSpace(sig.AppProtocol))
	transport := strings.ToLower(strings.TrimSpace(sig.Transport))

	cid := sig.CommunityID
	if cid == "" {
		cid = ComputeCommunityID(transport, sig.SrcIP, sig.DstIP, sig.SrcPort, sig.DstPort)
	}

	rawKey := fmt.Sprintf("%s|%s|%s|%s|%d|%s",
		sig.Detector, sig.RuleID, sig.SrcIP, sig.DstIP, sig.DstPort, appProto)
	sum := sha256.Sum256([]byte(rawKey))
	dedupKey := hex.EncodeToString(sum[:])

	ev := sig.Evidence
	if len(ev) == 0 {
		ev = json.RawMessage("{}")
	}
	conf := sig.Confidence
	if conf <= 0 {
		conf = 1.0
	}
	rev := sig.RuleRev
	if rev <= 0 {
		rev = 1
	}
	target := sig.TargetIP
	if target == "" {
		target = sig.DstIP
	}

	return model.DetectionAlert{
		ID:           "al_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		SourceID:     srcID,
		DedupKey:     dedupKey,
		WindowBucket: windowBucket,
		Detector:     sig.Detector,
		RuleID:       sig.RuleID,
		RuleRev:      rev,
		Title:        sig.Title,
		Category:     sig.Category,
		ClassType:    sig.ClassType,
		Severity:     sev,
		SeverityRank: model.SeverityRank(sev),
		Confidence:   conf,
		Status:       model.AlertOpen,
		CommunityID:  cid,
		Transport:    transport,
		AppProtocol:  appProto,
		SrcIP:        sig.SrcIP,
		SrcPort:      sig.SrcPort,
		DstIP:        sig.DstIP,
		DstPort:      sig.DstPort,
		TargetIP:     target,
		HitCount:     1,
		Summary:      sig.Summary,
		Evidence:     ev,
		FirstSeenNs:  ns,
		LastSeenNs:   ns,
	}
}

// ComputeCommunityID computes Community ID v1 using shark/pcaputil so flows,
// protocol events, and alerts join identically across all storage backends.
func ComputeCommunityID(transport, srcIP, dstIP string, srcPort, dstPort uint16) string {
	src, err1 := netip.ParseAddr(strings.TrimSpace(srcIP))
	dst, err2 := netip.ParseAddr(strings.TrimSpace(dstIP))
	if err1 != nil || err2 != nil {
		return ""
	}
	src = src.Unmap()
	dst = dst.Unmap()
	var proto layers.IPProtocol
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "tcp":
		proto = layers.IPProtocolTCP
	case "udp":
		proto = layers.IPProtocolUDP
	case "icmp":
		proto = layers.IPProtocolICMPv4
	case "icmp6", "ipv6-icmp":
		proto = layers.IPProtocolICMPv6
	case "sctp":
		proto = layers.IPProtocolSCTP
	default:
		if srcPort > 0 || dstPort > 0 {
			proto = layers.IPProtocolTCP
		} else {
			return ""
		}
	}
	return pcaputil.CommunityID(proto, src, dst, srcPort, dstPort)
}

// SplitEndpoint parses Shark's "ip:port" or "[ipv6]:port" or bare "ip" endpoint string.
func SplitEndpoint(raw string) (string, uint16) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		p, _ := strconv.ParseUint(portStr, 10, 16)
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap().String(), uint16(p)
		}
		return host, uint16(p)
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String(), 0
	}
	return raw, 0
}
