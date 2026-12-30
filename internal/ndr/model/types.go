// Package model defines transport- and database-agnostic domain entities for
// the FireBreak Network Detection and Response (NDR) subsystem.
package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	LiveSourceID = "live"

	JobQueued    = "queued"
	JobRunning   = "running"
	JobCompleted = "completed"
	JobFailed    = "failed"

	RulesetBuiltin  = "builtin"
	RulesetCustom   = "custom"
	RulesetImported = "imported"

	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"

	AlertOpen          = "open"
	AlertAcknowledged  = "acknowledged"
	AlertFalsePositive = "false_positive"
	AlertMitigated     = "mitigated"

	DirInbound  = "inbound"
	DirOutbound = "outbound"
	DirEastWest = "east_west"
	DirExternal = "external"

	DetectorSuricata = "suricata"
	DetectorSecVec   = "secvec"

	MaxProtocolAttributesBytes = 8192
	MaxAssetOpenPorts          = 64
	MaxAssetProtocols          = 32
)

func SeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

func SeverityFromRank(rank int) string {
	switch {
	case rank >= 4:
		return SeverityCritical
	case rank == 3:
		return SeverityHigh
	case rank == 2:
		return SeverityMedium
	case rank == 1:
		return SeverityLow
	default:
		return SeverityLow
	}
}

func NormalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityHigh:
		return SeverityHigh
	case SeverityMedium:
		return SeverityMedium
	case SeverityLow:
		return SeverityLow
	default:
		return SeverityMedium
	}
}

func ClassifyDirection(srcInternal, dstInternal bool) string {
	switch {
	case srcInternal && dstInternal:
		return DirEastWest
	case !srcInternal && dstInternal:
		return DirInbound
	case srcInternal && !dstInternal:
		return DirOutbound
	default:
		return DirExternal
	}
}

// SchemaMigration tracks deterministic DDL evolution across storage drivers.
type SchemaMigration struct {
	Version     int    `json:"version"`
	Description string `json:"description"`
	Checksum    string `json:"checksum"`
	AppliedAtNs int64  `json:"appliedAtNs"`
}

// SensorConfig stores global capture, detector, response, and retention settings.
type SensorConfig struct {
	Version            int64           `json:"version"`
	Enabled            bool            `json:"enabled"`
	Interface          string          `json:"interface"`
	BPFFilter          string          `json:"bpfFilter"`
	Promiscuous        bool            `json:"promiscuous"`
	HomeNets           []string        `json:"homeNets"`
	EnableSuricata     bool            `json:"enableSuricata"`
	EnableSecVec       bool            `json:"enableSecVec"`
	AnalyzerFlags      map[string]bool `json:"analyzerFlags"`
	AutoBanEnabled     bool            `json:"autoBanEnabled"`
	AutoBanMinSeverity string          `json:"autoBanMinSeverity"`
	AutoBanMinutes     int             `json:"autoBanMinutes"`
	RetentionDays      int             `json:"retentionDays"`
	MaxFlows           int             `json:"maxFlows"`
	MaxEvents          int             `json:"maxEvents"`
	MaxAlerts          int             `json:"maxAlerts"`
	UpdatedBy          string          `json:"updatedBy"`
	UpdatedAtNs        int64           `json:"updatedAtNs"`
}

func DefaultSensorConfig() SensorConfig {
	return SensorConfig{
		Version:            1,
		Enabled:            false,
		Interface:          "",
		BPFFilter:          "",
		Promiscuous:        true,
		HomeNets:           []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		EnableSuricata:     true,
		EnableSecVec:       true,
		AnalyzerFlags:      map[string]bool{},
		AutoBanEnabled:     false,
		AutoBanMinSeverity: SeverityCritical,
		AutoBanMinutes:     30,
		RetentionDays:      7,
		MaxFlows:           200000,
		MaxEvents:          100000,
		MaxAlerts:          50000,
		UpdatedBy:          "system",
	}
}

func (c *SensorConfig) NormalizeAndValidate() error {
	c.Interface = strings.TrimSpace(c.Interface)
	c.BPFFilter = strings.TrimSpace(c.BPFFilter)
	if len(c.BPFFilter) > 2048 {
		return errors.New("BPF 过滤表达式长度不能超过 2048 字节")
	}
	if len(c.HomeNets) == 0 {
		c.HomeNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	if len(c.HomeNets) > 64 {
		return errors.New("内网网段数量不能超过 64 个")
	}
	cleaned := make([]string, 0, len(c.HomeNets))
	for _, raw := range c.HomeNets {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			cleaned = append(cleaned, p.Masked().String())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			cleaned = append(cleaned, netip.PrefixFrom(a, a.BitLen()).String())
			continue
		}
		return fmt.Errorf("无效的内网 CIDR 或 IP 地址: %s", s)
	}
	if len(cleaned) == 0 {
		return errors.New("请至少配置一个有效的内网 CIDR 网段")
	}
	c.HomeNets = cleaned
	if c.AnalyzerFlags == nil {
		c.AnalyzerFlags = map[string]bool{}
	}
	switch c.AutoBanMinSeverity {
	case SeverityMedium, SeverityHigh, SeverityCritical:
	case "":
		c.AutoBanMinSeverity = SeverityCritical
	default:
		return errors.New("自动封禁最低等级仅支持 medium、high 或 critical")
	}
	if c.AutoBanMinutes == 0 {
		c.AutoBanMinutes = 30
	}
	if c.AutoBanMinutes < 1 || c.AutoBanMinutes > 43200 {
		return errors.New("自动封禁时长需在 1 至 43200 分钟之间")
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = 7
	}
	if c.RetentionDays < 1 || c.RetentionDays > 365 {
		return errors.New("数据保留天数需在 1 至 365 天之间")
	}
	if c.MaxFlows <= 0 {
		c.MaxFlows = 200000
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = 100000
	}
	if c.MaxAlerts <= 0 {
		c.MaxAlerts = 50000
	}
	if c.UpdatedBy == "" {
		c.UpdatedBy = "system"
	}
	return nil
}

// PcapJob tracks an uploaded offline PCAP/PCAPNG replay task.
type PcapJob struct {
	ID             string `json:"id"`
	Filename       string `json:"filename"`
	StoragePath    string `json:"-"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"sizeBytes"`
	Status         string `json:"status"`
	PacketsTotal   int64  `json:"packetsTotal"`
	BytesTotal     int64  `json:"bytesTotal"`
	FlowsTotal     int64  `json:"flowsTotal"`
	EventsTotal    int64  `json:"eventsTotal"`
	AlertsTotal    int64  `json:"alertsTotal"`
	CaptureFirstNs int64  `json:"captureFirstNs"`
	CaptureLastNs  int64  `json:"captureLastNs"`
	ErrorMessage   string `json:"errorMessage,omitempty"`
	CreatedBy      string `json:"createdBy"`
	CreatedAtNs    int64  `json:"createdAtNs"`
	StartedAtNs    int64  `json:"startedAtNs"`
	CompletedAtNs  int64  `json:"completedAtNs"`
}

// ValidationIssue describes a compile or validation diagnostic on a Suricata rule.
type ValidationIssue struct {
	Severity string `json:"severity"`
	Stage    string `json:"stage"`
	Line     int    `json:"line"`
	SID      int    `json:"sid,omitempty"`
	GID      int    `json:"gid,omitempty"`
	Keyword  string `json:"keyword,omitempty"`
	Message  string `json:"message"`
	Raw      string `json:"raw,omitempty"`
}

// SuricataRuleset represents a built-in or user-managed Suricata .rules bundle.
type SuricataRuleset struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Kind          string            `json:"kind"`
	Enabled       bool              `json:"enabled"`
	PriorityOrder int               `json:"priorityOrder"`
	TotalRules    int               `json:"totalRules"`
	ValidRules    int               `json:"validRules"`
	InvalidRules  int               `json:"invalidRules"`
	Diagnostics   []ValidationIssue `json:"diagnostics"`
	SHA256        string            `json:"sha256"`
	Content       string            `json:"content,omitempty"`
	UpdatedBy     string            `json:"updatedBy"`
	CreatedAtNs   int64             `json:"createdAtNs"`
	UpdatedAtNs   int64             `json:"updatedAtNs"`
}

// FlowRecord persists a connection flow summary derived from shark.FlowRecord.
type FlowRecord struct {
	ID          string `json:"id"`
	SourceID    string `json:"sourceId"`
	CommunityID string `json:"communityId"`
	Transport   string `json:"transport"`
	AppProtocol string `json:"appProtocol"`
	VLANID      uint16 `json:"vlanId"`
	SrcIP       string `json:"srcIp"`
	SrcPort     uint16 `json:"srcPort"`
	DstIP       string `json:"dstIp"`
	DstPort     uint16 `json:"dstPort"`
	SrcInternal bool   `json:"srcInternal"`
	DstInternal bool   `json:"dstInternal"`
	Direction   string `json:"direction"`
	SrcCountry  string `json:"srcCountry"`
	DstCountry  string `json:"dstCountry"`
	PacketsC2S  uint64 `json:"packetsC2S"`
	PacketsS2C  uint64 `json:"packetsS2C"`
	BytesC2S    uint64 `json:"bytesC2S"`
	BytesS2C    uint64 `json:"bytesS2C"`
	TCPFlagsC2S uint8  `json:"tcpFlagsC2S"`
	TCPFlagsS2C uint8  `json:"tcpFlagsS2C"`
	CloseReason string `json:"closeReason"`
	FirstSeenNs int64  `json:"firstSeenNs"`
	LastSeenNs  int64  `json:"lastSeenNs"`
	DurationMs  int64  `json:"durationMs"`
}

// ProtocolEvent persists an L7 decoded protocol event summary from shark.Event.
type ProtocolEvent struct {
	ID             string          `json:"id"`
	SourceID       string          `json:"sourceId"`
	CommunityID    string          `json:"communityId"`
	SharkFlowID    uint64          `json:"sharkFlowId"`
	TxID           uint64          `json:"txId"`
	ResponseToTxID uint64          `json:"responseToTxId"`
	Direction      uint8           `json:"direction"`
	Transport      string          `json:"transport"`
	Protocol       string          `json:"protocol"`
	Status         string          `json:"status"`
	Completeness   string          `json:"completeness,omitempty"`
	ExpertCode     string          `json:"expertCode,omitempty"`
	SrcIP          string          `json:"srcIp"`
	SrcPort        uint16          `json:"srcPort"`
	DstIP          string          `json:"dstIp"`
	DstPort        uint16          `json:"dstPort"`
	PayloadLength  int             `json:"payloadLength"`
	Summary        string          `json:"summary"`
	Attributes     json.RawMessage `json:"attributes"`
	TimestampNs    int64           `json:"timestampNs"`
}

// DetectionAlert is the unified threat alert produced by Suricata, SecVec, or
// future pluggable Analyzer implementations.
type DetectionAlert struct {
	ID           string          `json:"id"`
	SourceID     string          `json:"sourceId"`
	DedupKey     string          `json:"-"`
	WindowBucket int64           `json:"-"`
	Detector     string          `json:"detector"`
	RuleID       string          `json:"ruleId"`
	RuleRev      int             `json:"ruleRev"`
	Title        string          `json:"title"`
	Category     string          `json:"category"`
	ClassType    string          `json:"classType,omitempty"`
	Severity     string          `json:"severity"`
	SeverityRank int             `json:"severityRank"`
	Confidence   float32         `json:"confidence"`
	Status       string          `json:"status"`
	BanRuleID    string          `json:"banRuleId,omitempty"`
	DisposedBy   string          `json:"disposedBy,omitempty"`
	DisposedAtNs int64           `json:"disposedAtNs,omitempty"`
	CommunityID  string          `json:"communityId"`
	Transport    string          `json:"transport"`
	AppProtocol  string          `json:"appProtocol"`
	SrcIP        string          `json:"srcIp"`
	SrcPort      uint16          `json:"srcPort"`
	DstIP        string          `json:"dstIp"`
	DstPort      uint16          `json:"dstPort"`
	TargetIP     string          `json:"targetIp,omitempty"`
	HitCount     int64           `json:"hitCount"`
	Summary      string          `json:"summary"`
	Evidence     json.RawMessage `json:"evidence"`
	FirstSeenNs  int64           `json:"firstSeenNs"`
	LastSeenNs   int64           `json:"lastSeenNs"`
}

// HostAsset aggregates observed ports, protocols, traffic volumes, and alerts per IP.
type HostAsset struct {
	SourceID        string   `json:"sourceId"`
	IP              string   `json:"ip"`
	IsInternal      bool     `json:"isInternal"`
	Country         string   `json:"country"`
	City            string   `json:"city"`
	OpenPorts       []uint16 `json:"openPorts"`
	AppProtocols    []string `json:"appProtocols"`
	FlowsInbound    int64    `json:"flowsInbound"`
	FlowsOutbound   int64    `json:"flowsOutbound"`
	BytesInbound    int64    `json:"bytesInbound"`
	BytesOutbound   int64    `json:"bytesOutbound"`
	AlertCount      int64    `json:"alertCount"`
	MaxSeverityRank int      `json:"maxSeverityRank"`
	FirstSeenNs     int64    `json:"firstSeenNs"`
	LastSeenNs      int64    `json:"lastSeenNs"`
}

// TopologyEdge aggregates directed communication between two endpoints.
type TopologyEdge struct {
	SourceID        string `json:"sourceId"`
	SrcIP           string `json:"srcIp"`
	DstIP           string `json:"dstIp"`
	DstPort         uint16 `json:"dstPort"`
	Transport       string `json:"transport"`
	AppProtocol     string `json:"appProtocol"`
	Direction       string `json:"direction"`
	FlowCount       int64  `json:"flowCount"`
	PacketCount     int64  `json:"packetCount"`
	ByteCount       int64  `json:"byteCount"`
	AlertCount      int64  `json:"alertCount"`
	MaxSeverityRank int    `json:"maxSeverityRank"`
	FirstSeenNs     int64  `json:"firstSeenNs"`
	LastSeenNs      int64  `json:"lastSeenNs"`
}

// TrafficRollup1m stores pre-aggregated 1-minute counters by source and protocol.
type TrafficRollup1m struct {
	SourceID       string `json:"sourceId"`
	BucketStartNs  int64  `json:"bucketStartNs"`
	AppProtocol    string `json:"appProtocol"`
	FlowsCount     int64  `json:"flowsCount"`
	PacketsCount   int64  `json:"packetsCount"`
	BytesCount     int64  `json:"bytesCount"`
	EventsCount    int64  `json:"eventsCount"`
	AlertsSuricata int64  `json:"alertsSuricata"`
	AlertsSecVec   int64  `json:"alertsSecVec"`
	AlertsExt      int64  `json:"alertsExt"`
}

// Cursor implements keyset pagination over (TimestampNs DESC, ID DESC).
type Cursor struct {
	TimestampNs int64  `json:"ts"`
	ID          string `json:"id"`
}

func EncodeCursor(c Cursor) string {
	if c.TimestampNs == 0 && c.ID == "" {
		return ""
	}
	raw := strconv.FormatInt(c.TimestampNs, 10) + "|" + c.ID
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func DecodeCursor(token string) (*Cursor, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, errors.New("分页游标无效")
	}
	tsPart, idPart, ok := strings.Cut(string(b), "|")
	if !ok || idPart == "" {
		return nil, errors.New("分页游标格式无效")
	}
	ts, err := strconv.ParseInt(tsPart, 10, 64)
	if err != nil {
		return nil, errors.New("分页游标时间戳无效")
	}
	return &Cursor{TimestampNs: ts, ID: idPart}, nil
}

type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
	Total int64  `json:"total"`
}

type FlowQuery struct {
	SourceID    string `json:"sourceId"`
	CommunityID string `json:"communityId,omitempty"`
	IP          string `json:"ip,omitempty"`
	Port        uint16 `json:"port,omitempty"`
	Transport   string `json:"transport,omitempty"`
	AppProtocol string `json:"appProtocol,omitempty"`
	Direction   string `json:"direction,omitempty"`
	SinceNs     int64  `json:"sinceNs,omitempty"`
	UntilNs     int64  `json:"untilNs,omitempty"`
	Cursor      string `json:"cursor,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

type AlertQuery struct {
	SourceID    string `json:"sourceId"`
	Detector    string `json:"detector,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Status      string `json:"status,omitempty"`
	IP          string `json:"ip,omitempty"`
	RuleID      string `json:"ruleId,omitempty"`
	CommunityID string `json:"communityId,omitempty"`
	Search      string `json:"search,omitempty"`
	SinceNs     int64  `json:"sinceNs,omitempty"`
	UntilNs     int64  `json:"untilNs,omitempty"`
	Cursor      string `json:"cursor,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

type AssetQuery struct {
	SourceID string `json:"sourceId"`
	Internal *bool  `json:"internal,omitempty"`
	Search   string `json:"search,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

type TopologyQuery struct {
	SourceID    string `json:"sourceId"`
	AppProtocol string `json:"appProtocol,omitempty"`
	AlertsOnly  bool   `json:"alertsOnly,omitempty"`
	MaxNodes    int    `json:"maxNodes,omitempty"`
	MaxEdges    int    `json:"maxEdges,omitempty"`
}

type TopologyGraph struct {
	Nodes []HostAsset    `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
}

type SeriesBucket struct {
	BucketStartNs  int64 `json:"bucketStartNs"`
	Flows          int64 `json:"flows"`
	Packets        int64 `json:"packets"`
	Bytes          int64 `json:"bytes"`
	Events         int64 `json:"events"`
	AlertsSuricata int64 `json:"alertsSuricata"`
	AlertsSecVec   int64 `json:"alertsSecVec"`
	AlertsExt      int64 `json:"alertsExt"`
}

type ProtocolMetric struct {
	AppProtocol string `json:"appProtocol"`
	Flows       int64  `json:"flows"`
	Bytes       int64  `json:"bytes"`
	Events      int64  `json:"events"`
}

type DetectorMetric struct {
	Detector string `json:"detector"`
	Alerts   int64  `json:"alerts"`
	Hits     int64  `json:"hits"`
}

type SeverityMetric struct {
	Severity string `json:"severity"`
	Alerts   int64  `json:"alerts"`
}

type OverviewMetrics struct {
	SourceID       string           `json:"sourceId"`
	FlowsTotal     int64            `json:"flowsTotal"`
	PacketsTotal   int64            `json:"packetsTotal"`
	BytesTotal     int64            `json:"bytesTotal"`
	EventsTotal    int64            `json:"eventsTotal"`
	HostsTotal     int64            `json:"hostsTotal"`
	InternalHosts  int64            `json:"internalHosts"`
	ExternalHosts  int64            `json:"externalHosts"`
	AlertsTotal    int64            `json:"alertsTotal"`
	AlertsOpen     int64            `json:"alertsOpen"`
	AlertsHighPlus int64            `json:"alertsHighPlus"`
	Series         []SeriesBucket   `json:"series"`
	Protocols      []ProtocolMetric `json:"protocols"`
	Detectors      []DetectorMetric `json:"detectors"`
	Severities     []SeverityMetric `json:"severities"`
}
