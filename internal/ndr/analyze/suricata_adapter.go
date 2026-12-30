package analyze

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/yaklang/shark/suricata"

	"github.com/yaklang/firebreak/internal/ndr/model"
)

type suricataEvidence struct {
	GID           int    `json:"gid"`
	SID           int    `json:"sid"`
	Rev           int    `json:"rev"`
	Action        string `json:"action,omitempty"`
	ClassType     string `json:"classType,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	AppProto      string `json:"appProto,omitempty"`
	Direction     int    `json:"direction"`
	View          string `json:"view,omitempty"`
	Target        string `json:"target,omitempty"`
	FlowID        uint64 `json:"flowId,omitempty"`
	TCPFlowID     uint64 `json:"tcpFlowId,omitempty"`
	TransactionID uint64 `json:"transactionId,omitempty"`
	PacketCount   int    `json:"packetCount,omitempty"`
}

// SignalFromSuricata converts an owned shark/suricata.Alert into a normalized
// NDR Signal ready for deduplication, storage, and response hooks.
func SignalFromSuricata(sourceID string, a *suricata.Alert, priorityHint int) Signal {
	if a == nil {
		return Signal{}
	}
	gid := a.GID
	if gid <= 0 {
		gid = 1
	}
	ruleID := fmt.Sprintf("%d:%d", gid, a.SID)
	title := strings.TrimSpace(a.Message)
	if title == "" {
		title = "Suricata Rule " + ruleID
	}

	proto := strings.ToLower(strings.TrimSpace(a.Protocol))
	appProto := strings.ToLower(strings.TrimSpace(a.AppProto))
	transport := inferTransport(proto)
	if appProto == "" {
		appProto = proto
	}

	sev := mapSuricataSeverity(priorityHint, a.ClassType)
	cat := mapSuricataCategory(a.ClassType)

	srcPort := uint16(max(0, min(65535, a.SrcPort)))
	dstPort := uint16(max(0, min(65535, a.DstPort)))
	cid := ComputeCommunityID(transport, a.SrcIP, a.DstIP, srcPort, dstPort)

	targetIP := a.DstIP
	if strings.EqualFold(a.Target, "src_ip") && a.SrcIP != "" {
		targetIP = a.SrcIP
	}

	evBytes, _ := json.Marshal(suricataEvidence{
		GID:           gid,
		SID:           a.SID,
		Rev:           a.Rev,
		Action:        a.Action,
		ClassType:     a.ClassType,
		Protocol:      proto,
		AppProto:      appProto,
		Direction:     a.Direction,
		View:          a.View,
		Target:        a.Target,
		FlowID:        a.FlowID,
		TCPFlowID:     a.TCPFlowID,
		TransactionID: a.TransactionID,
		PacketCount:   len(a.PacketRefs),
	})

	summary := strings.TrimSpace(a.Summary)
	if summary == "" {
		summary = fmt.Sprintf("%s (%s %s:%d -> %s:%d)", title, strings.ToUpper(appProto), a.SrcIP, srcPort, a.DstIP, dstPort)
	}

	return Signal{
		Detector:    model.DetectorSuricata,
		RuleID:      ruleID,
		RuleRev:     max(1, a.Rev),
		Title:       title,
		Category:    cat,
		ClassType:   a.ClassType,
		Severity:    sev,
		Confidence:  1.0,
		SourceID:    sourceID,
		CommunityID: cid,
		Transport:   transport,
		AppProtocol: appProto,
		SrcIP:       a.SrcIP,
		SrcPort:     srcPort,
		DstIP:       a.DstIP,
		DstPort:     dstPort,
		TargetIP:    targetIP,
		OccurredAt:  a.Timestamp,
		Summary:     summary,
		Evidence:    evBytes,
	}
}

func inferTransport(proto string) string {
	switch proto {
	case "udp", "dns", "snmp", "ntp", "dhcp", "tftp", "sip", "ikev2":
		return "udp"
	case "icmp":
		return "icmp"
	case "icmpv6", "ipv6-icmp":
		return "icmp6"
	default:
		return "tcp"
	}
}

func mapSuricataSeverity(priority int, classtype string) string {
	switch priority {
	case 1:
		return model.SeverityCritical
	case 2:
		return model.SeverityHigh
	case 3:
		return model.SeverityMedium
	case 4:
		return model.SeverityLow
	}
	switch strings.ToLower(strings.TrimSpace(classtype)) {
	case "shellcode-detect", "trojan-activity", "exploit-kit", "attempted-admin", "successful-admin":
		return model.SeverityCritical
	case "web-application-attack", "coin-mining", "attempted-user", "successful-user", "command-and-control":
		return model.SeverityHigh
	case "network-scan", "attempted-recon", "protocol-command-decode", "suspicious-login":
		return model.SeverityMedium
	default:
		return model.SeverityMedium
	}
}

func mapSuricataCategory(classtype string) string {
	switch strings.ToLower(strings.TrimSpace(classtype)) {
	case "shellcode-detect", "exploit-kit", "web-application-attack":
		return "代码/命令执行"
	case "trojan-activity", "command-and-control":
		return "命令与控制"
	case "coin-mining":
		return "资源劫持与挖矿"
	case "network-scan", "attempted-recon":
		return "主动侦察"
	case "attempted-admin", "successful-admin", "attempted-user", "suspicious-login":
		return "凭据访问"
	case "protocol-command-decode":
		return "协议异常与利用"
	default:
		if classtype != "" {
			return classtype
		}
		return "规则签名命中"
	}
}
