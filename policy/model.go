// Package policy defines the versioned policy shared by Core and Edge.
package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/yaklang/firebreak/firetpl"
	"github.com/yaklang/firebreak/sitemap"
	"gopkg.in/yaml.v3"
)

const (
	ModeRestrictedByStartup   = "startup_shadow_only"
	ModeRestrictedByDiscovery = "discovery_disabled"
	ModeRestrictedByState     = "local_state_unavailable"
)

type Strategy struct {
	HitCount      int `json:"hitCount"`
	WindowSeconds int `json:"windowSeconds"`
	BlockSeconds  int `json:"blockSeconds"`
	RatePerSecond int `json:"ratePerSecond"`
}
type Diagnostics struct {
	Level  string `json:"level"`
	Before int    `json:"before"`
	After  int    `json:"after"`
}
type Definition struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Engine      string      `json:"engine"`
	Severity    string      `json:"severity"`
	Source      string      `json:"source"`
	Kind        string      `json:"kind"`
	Action      string      `json:"action"`
	Strategy    Strategy    `json:"strategy"`
	Diagnostics Diagnostics `json:"diagnostics"`
	Priority    int         `json:"priority"`
	TargetIDs   []string    `json:"targetIds"`
	TTLMinutes  int         `json:"ttlMinutes"`
}
type Version struct {
	ID         string     `json:"id"`
	Revision   int        `json:"revision"`
	Definition Definition `json:"definition"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
}
type Policy struct {
	Blacklist       *BlacklistPolicy              `json:"blacklist,omitempty"`
	Whitelist       *WhitelistPolicy              `json:"whitelist,omitempty"`
	Exceptions      *ExceptionPolicy              `json:"httpExceptions,omitempty"`
	SiteMapLearning *sitemap.LearningPolicy       `json:"siteMapLearning,omitempty"`
	SecVec          *SecVecPolicy                 `json:"secvec,omitempty"`
	CompiledImages  *firetpl.PrebuiltPolicyImages `json:"compiledImages,omitempty"`
	Generation      int64                         `json:"generation"`
	Channels        firetpl.ChannelConfig         `json:"channels,omitempty"`
	Evidence        EvidenceConfig                `json:"evidence,omitempty"`
	Rules           []Version                     `json:"rules"`
}
type Sample struct {
	IP          string              `json:"ip"`
	Host        string              `json:"host"`
	Path        string              `json:"path"`
	Method      string              `json:"method"`
	Body        string              `json:"body"`
	Proto       string              `json:"proto,omitempty"`
	Query       string              `json:"query,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	HeaderOrder []string            `json:"headerOrder,omitempty"`
	RawRequest  string              `json:"rawRequest,omitempty"`
}
type Match struct {
	RequestAtMs   int64              `json:"requestAtMs,omitempty"`
	MetadataOnly  bool               `json:"metadataOnly,omitempty"`
	Mode          string             `json:"mode,omitempty"`
	WouldDecision string             `json:"wouldDecision,omitempty"`
	Evidence      []byte             `json:"evidence,omitempty"`
	EvidenceID    string             `json:"evidenceId,omitempty"`
	SecVec        *SecVecVerdictMeta `json:"secvec,omitempty"`
	ID            string             `json:"id"`
	RuleID        string             `json:"ruleId"`
	Revision      int                `json:"revision"`
	EdgeID        string             `json:"edgeId"`
	At            time.Time          `json:"at"`
	Sample        Sample             `json:"sample"`
	Decision      string             `json:"decision"`
	Engine        string             `json:"engine"`
	Severity      string             `json:"severity"`
	StrategyLabel string             `json:"strategyLabel"`
	Reason        string             `json:"reason"`
	Diagnostics   Diagnostics        `json:"diagnostics"`
}
type Report struct {
	BlacklistSupport     string                   `json:"blacklistSupport,omitempty"`
	BlacklistRevision    int64                    `json:"blacklistRevision,omitempty"`
	BlacklistCounts      map[string]BlacklistStat `json:"blacklistCounts24h,omitempty"`
	WhitelistRevision    int64                    `json:"whitelistRevision,omitempty"`
	WhitelistHits        uint64                   `json:"whitelistHits,omitempty"`
	ExceptionSupport     string                   `json:"exceptionSupport,omitempty"`
	ExceptionRevision    int64                    `json:"exceptionRevision,omitempty"`
	ExceptionCounts      map[string]uint64        `json:"exceptionCounts24h,omitempty"`
	SiteMapSupport       string                   `json:"siteMapSupport,omitempty"`
	SiteMapRevision      int64                    `json:"siteMapRevision,omitempty"`
	SiteMapDeltas        []sitemap.SiteDelta      `json:"siteMapDeltas,omitempty"`
	SecVec               *SecVecReportStats       `json:"secvec,omitempty"`
	HTTPShadow           *HTTPShadowInfo          `json:"httpShadow,omitempty"`
	ObservedSites        int                      `json:"observedSites"`
	Observed             uint64                   `json:"observed"`
	WouldBlock           uint64                   `json:"wouldBlock"`
	ObservationSkipped   uint64                   `json:"observationSkipped"`
	ObservationErrors    uint64                   `json:"observationErrors"`
	ObservationTruncated uint64                   `json:"observationTruncated"`
	Mode                 string                   `json:"mode,omitempty"`
	PCAP                 *PcapReport              `json:"pcap,omitempty"`
	Traffic              []WebsiteTraffic         `json:"traffic,omitempty"`
	Sites                []Site                   `json:"sites,omitempty"`
	SitesTruncated       bool                     `json:"sitesTruncated,omitempty"`
	ProtectedSites       int                      `json:"protectedSites"`
	Rules                []Version                `json:"rules"`
	Error                string                   `json:"error,omitempty"`
	Generation           int64                    `json:"generation"`
	ObservedAt           time.Time                `json:"observedAt"`
	StartedAt            time.Time                `json:"startedAt"`
	Inspected            uint64                   `json:"inspected"`
	Blocked              uint64                   `json:"blocked"`
	OverloadDropped      uint64                   `json:"overloadDropped,omitempty"`
	OverloadPassed       uint64                   `json:"overloadPassed,omitempty"`
	RuleErrors           uint64                   `json:"ruleErrors,omitempty"`
	RulePanics           uint64                   `json:"rulePanics,omitempty"`
	RuleBreakerTrips     uint64                   `json:"ruleBreakerTrips,omitempty"`
	RulesTripped         int                      `json:"rulesTripped,omitempty"`
	RecoveredPanics      uint64                   `json:"recoveredPanics,omitempty"`
	Matches              []Match                  `json:"matches"`
}

type HTTPShadowInfo struct {
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

type PacketRule struct {
	ID         string `json:"id"`
	SID        int    `json:"sid"`
	Name       string `json:"name"`
	Source     string `json:"source"`
	Hits       uint64 `json:"hits"`
	Errors     uint64 `json:"errors"`
	Suppressed uint64 `json:"suppressed"`
}
type PcapReport struct {
	Rules     []PacketRule   `json:"rules"`
	Inspected uint64         `json:"inspected"`
	Detected  uint64         `json:"detected"`
	Source    string         `json:"source"`
	Matches   []Match        `json:"-"`
	Traffic   *PacketTraffic `json:"traffic,omitempty"`
}

// Packet and message counters have different denominators. Protocol rows are
// bounded aggregates; no payloads, DNS names, IPs or request URLs are retained.
type ProtocolTraffic struct {
	Protocol       string `json:"protocol"`
	Packets        uint64 `json:"packets"`
	Bytes          uint64 `json:"bytes"`
	Messages       uint64 `json:"messages"`
	Requests       uint64 `json:"requests"`
	Responses      uint64 `json:"responses"`
	RecentRequests uint64 `json:"recentRequests"`
	Malformed      uint64 `json:"malformed"`
	Incomplete     uint64 `json:"incomplete"`
	Limited        uint64 `json:"limited"`
}
type PacketTraffic struct {
	CiphertextFlows       uint64            `json:"ciphertextFlows"`
	SignatureDiagnostics  map[string]uint64 `json:"signatureDiagnostics,omitempty"`
	RecentDriverDropped   uint64            `json:"recentDriverDropped"`
	RecentAnalysisDropped uint64            `json:"recentAnalysisDropped"`
	AnalysisDropped       uint64            `json:"analysisDropped"`
	AnalysisQueued        uint64            `json:"analysisQueued"`
	AnalysisSkipped       uint64            `json:"analysisSkipped"`
	StreamLimited         uint64            `json:"streamLimited"`
	FlowLimited           uint64            `json:"flowLimited"`
	Packets               uint64            `json:"packets"`
	Bytes                 uint64            `json:"bytes"`
	WireBytes             uint64            `json:"wireBytes"`
	IPv4                  uint64            `json:"ipv4"`
	IPv6                  uint64            `json:"ipv6"`
	NonIP                 uint64            `json:"nonIP"`
	Truncated             uint64            `json:"truncated"`
	Malformed             uint64            `json:"malformed"`
	UnknownMessages       uint64            `json:"unknownMessages"`
	DriverStatsAvailable  bool              `json:"driverStatsAvailable"`
	DriverReceived        uint64            `json:"driverReceived"`
	DriverDropped         uint64            `json:"driverDropped"`
	InterfaceDropped      uint64            `json:"interfaceDropped"`
	FlowsCreated          uint64            `json:"flowsCreated"`
	FlowsClosed           uint64            `json:"flowsClosed"`
	ActiveFlows           uint64            `json:"activeFlows"`
	PeakFlows             uint64            `json:"peakFlows"`
	ReassemblyGaps        uint64            `json:"reassemblyGaps"`
	ResourceLimits        uint64            `json:"resourceLimits"`
	RecentPackets         uint64            `json:"recentPackets"`
	RecentBytes           uint64            `json:"recentBytes"`
	Transports            []ProtocolTraffic `json:"transports"`
	Protocols             []ProtocolTraffic `json:"protocols"`
	StartedAt             time.Time         `json:"startedAt"`
	ObservedAt            time.Time         `json:"observedAt"`
}

type TrafficBucket struct {
	At       time.Time `json:"at"`
	Requests uint64    `json:"requests"`
}

// WebsiteTraffic counts arriving and completed requests on an admitted domain. The
// minute window uses bounded hashed sets; no visitor IPs or URL paths leave Edge.
type HTTPCount struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

type WebsiteTraffic struct {
	ShieldEnabled        *bool           `json:"shieldEnabled,omitempty"`
	SecVecHits           *uint64         `json:"secvecHits,omitempty"`
	Observation          string          `json:"observation,omitempty"`
	ObservationDropped   uint64          `json:"observationDropped,omitempty"`
	ObservationTruncated uint64          `json:"observationTruncated,omitempty"`
	Totals               *HTTPDimensions `json:"totals,omitempty"`
	Observed             uint64          `json:"observed"`
	StatusClasses        []HTTPCount     `json:"statusClasses"`
	ConfiguredMode       string          `json:"configuredMode,omitempty"`
	Protection           string          `json:"protection,omitempty"`
	PlanState            string          `json:"planState,omitempty"`
	ProtectionMode       string          `json:"protectionMode"`
	Platforms            []HTTPCount     `json:"platforms"`
	Devices              []HTTPCount     `json:"devices"`
	Browsers             []HTTPCount     `json:"browsers"`
	StatusCodes          []HTTPCount     `json:"statusCodes"`
	ID                   string          `json:"id"`
	Host                 string          `json:"host"`
	Requests             uint64          `json:"requests"`
	Forwarded            uint64          `json:"forwarded"`
	Blocked              uint64          `json:"blocked"`
	Errors               uint64          `json:"errors"`
	RecentRequests       uint64          `json:"recentRequests"`
	RecentErrors         uint64          `json:"recentErrors"`
	PV                   uint64          `json:"pv"`
	Visitors             uint64          `json:"visitors"`
	Complete             bool            `json:"complete"`
	Buckets              []TrafficBucket `json:"buckets"`
	StartedAt            time.Time       `json:"startedAt"`
	ObservedAt           time.Time       `json:"observedAt"`
	Completed            uint64          `json:"completed"`
	InFlight             uint64          `json:"inFlight"`
	RecentCompleted      uint64          `json:"recentCompleted"`
}

// HTTPDimensions are cumulative numeric counters for lossless Core rollups.
// No ordinary visitor IP, URL, header or payload is uploaded.
type HTTPDimensions struct {
	Platforms   []HTTPCount `json:"platforms"`
	Devices     []HTTPCount `json:"devices"`
	Browsers    []HTTPCount `json:"browsers"`
	StatusCodes []HTTPCount `json:"statusCodes"`
}

// Site is a reported application endpoint behind an admitted website. It does
// not expose command lines, credentials, candidate files, or request contents.
type Site struct {
	ProtectionMode string `json:"protectionMode,omitempty"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	Host           string `json:"host"`
	Listen         string `json:"listen"`
	Upstream       string `json:"upstream"`
	TLS            string `json:"tls"`
	Engine         string `json:"engine"`
	Runtime        string `json:"runtime"`
}

// Baseline installs the 30 built-in FireTpl YAML protection templates
// spanning Request-Only, Dual (Request+Response), Response-Only (DLP/stacktrace),
// multipart streaming file upload, and sliding-window frequency defenses.
func Baseline() []Version {
	builtins, err := firetpl.LoadBuiltinRules()
	if err != nil {
		return nil
	}
	out := make([]Version, 0, len(builtins))
	for _, b := range builtins {
		t := b.Template
		sev := t.Meta.Severity
		if sev == "" {
			sev = "high"
		}
		prio := t.Meta.Priority
		if prio < 1 || prio > 1000 {
			prio = 100
		}
		action := t.Mitigation.Action
		if action == "" {
			action = "block"
		}
		strategy := Strategy{HitCount: 3, WindowSeconds: 60, BlockSeconds: 300, RatePerSecond: 10}
		if t.Frequency != nil && t.Frequency.Enabled {
			if t.Frequency.Threshold > 0 {
				strategy.HitCount = t.Frequency.Threshold
			}
			if t.Frequency.WindowParsed > 0 {
				strategy.WindowSeconds = max(1, int(t.Frequency.WindowParsed.Seconds()))
			}
			if t.Mitigation.BanParsed > 0 {
				strategy.BlockSeconds = max(1, int(t.Mitigation.BanParsed.Seconds()))
			}
			if t.Frequency.RatePerSecond > 0 {
				strategy.RatePerSecond = t.Frequency.RatePerSecond
			}
		}
		out = append(out, Version{
			ID:       b.ID,
			Revision: 1,
			Definition: Definition{
				Name:        t.Meta.Name,
				Description: t.Meta.Description,
				Engine:      "firetpl",
				Severity:    sev,
				Source:      b.YAML,
				Kind:        "standard",
				Action:      action,
				Strategy:    strategy,
				Diagnostics: Diagnostics{Level: "request"},
				Priority:    prio,
				TargetIDs:   []string{"*"},
			},
		})
	}
	return out
}

// BaselineFireTpl aliases Baseline for existing callers.
func BaselineFireTpl() []Version {
	return Baseline()
}

// BuildEmergencyIPFireTpl builds an emergency FireTpl YAML rule targeting one or more source IPs.
func BuildEmergencyIPFireTpl(id, name, desc string, ips []string, action string, priority, ttlMinutes int) Definition {
	if action == "" {
		action = "block"
	}
	if priority < 1 || priority > 1000 {
		priority = 10
	}
	escaped := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			escaped = append(escaped, regexp.QuoteMeta(ip))
		}
	}
	pattern := "^$"
	if len(escaped) > 0 {
		pattern = "^(?:" + strings.Join(escaped, "|") + ")$"
	}
	tpl := map[string]any{
		"schema": firetpl.SchemaV1,
		"id":     id,
		"meta": map[string]any{
			"name":        name,
			"description": desc,
			"severity":    "high",
			"priority":    priority,
		},
		"request": map[string]any{
			"matchers-condition": "and",
			"matchers": []map[string]any{
				{
					"type":  "regex",
					"part":  "ip",
					"regex": []string{pattern},
				},
			},
		},
		"mitigation": map[string]any{
			"action": action,
			"mode":   "enforce",
		},
	}
	rawYAML, _ := yaml.Marshal(tpl)
	return Definition{
		Name:        name,
		Description: desc,
		Engine:      "firetpl",
		Severity:    "high",
		Source:      string(rawYAML),
		Kind:        "emergency",
		Action:      action,
		Priority:    priority,
		TargetIDs:   []string{"*"},
		TTLMinutes:  ttlMinutes,
		Strategy: Strategy{
			HitCount:      3,
			WindowSeconds: 60,
			BlockSeconds:  300,
			RatePerSecond: 5,
		},
		Diagnostics: Diagnostics{Level: "summary"},
	}
}

// BuildPathFireTpl constructs a standard FireTpl YAML rule matching path prefix or exact equality.
func BuildPathFireTpl(id, name, pathPattern string, exact bool, action string) Definition {
	if action == "" {
		action = "block"
	}
	regexPat := "^" + regexp.QuoteMeta(pathPattern)
	if exact {
		regexPat += "$"
	}
	tpl := map[string]any{
		"schema": firetpl.SchemaV1,
		"id":     id,
		"meta": map[string]any{
			"name":     name,
			"severity": "high",
			"priority": 100,
		},
		"request": map[string]any{
			"matchers-condition": "and",
			"matchers": []map[string]any{
				{
					"type":  "regex",
					"part":  "path",
					"regex": []string{regexPat},
				},
			},
		},
		"mitigation": map[string]any{
			"action": action,
			"mode":   "enforce",
		},
	}
	if len(pathPattern) >= 2 {
		tpl["request_fast_pattern"] = map[string]any{
			"literals":         []string{pathPattern},
			"case_insensitive": true,
		}
	}
	rawYAML, _ := yaml.Marshal(tpl)
	return Definition{
		Name:        name,
		Description: fmt.Sprintf("FireTpl path rule for %s", pathPattern),
		Engine:      "firetpl",
		Severity:    "high",
		Source:      string(rawYAML),
		Kind:        "standard",
		Action:      action,
		Priority:    100,
		TargetIDs:   []string{"*"},
		Strategy: Strategy{
			HitCount:      3,
			WindowSeconds: 60,
			BlockSeconds:  300,
			RatePerSecond: 10,
		},
		Diagnostics: Diagnostics{Level: "request"},
	}
}
