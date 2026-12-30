package ndr

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"

	"github.com/yaklang/firebreak/internal/ndr/caphelper"
	"github.com/yaklang/firebreak/internal/ndr/model"
)

// NetworkInterface summarizes a host capture device reported by libpcap via
// the privileged firebreak-cap helper process.
type NetworkInterface = caphelper.NetworkInterface

// ListInterfaces enumerates available packet capture devices through the
// firebreak-cap helper probe, falling back to pure-Go net.Interfaces() when the
// helper binary is not built yet or libpcap enumeration fails.
func ListInterfaces() ([]NetworkInterface, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	probe := caphelper.NewClient().Probe(ctx)
	return listInterfacesFromProbe(probe)
}

func listInterfacesFromProbe(probe caphelper.ProbeReport) ([]NetworkInterface, error) {
	if len(probe.Interfaces) > 0 {
		out := make([]NetworkInterface, len(probe.Interfaces))
		copy(out, probe.Interfaces)
		return out, nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		if strings.TrimSpace(probe.Error) != "" {
			return []NetworkInterface{}, errors.New(probe.Error)
		}
		return []NetworkInterface{}, err
	}
	out := make([]NetworkInterface, 0, len(ifaces))
	for _, item := range ifaces {
		addrs, addrErr := item.Addrs()
		if addrErr != nil && len(addrs) == 0 {
			addrs = nil
		}
		ips := make([]string, 0, len(addrs))
		isLoop := item.Flags&net.FlagLoopback != 0 || strings.EqualFold(item.Name, "lo") || strings.EqualFold(item.Name, "lo0")
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if len(ip) == 0 {
				continue
			}
			s := ip.String()
			if !slices.Contains(ips, s) {
				ips = append(ips, s)
			}
			if ip.IsLoopback() {
				isLoop = true
			}
		}
		out = append(out, NetworkInterface{
			Name:        item.Name,
			Description: "",
			Addresses:   ips,
			Loopback:    isLoop,
			Up:          item.Flags&net.FlagUp != 0 || len(ips) > 0 || !isLoop,
		})
	}
	return out, nil
}

// BuildEffectiveBPF combines an optional operator BPF expression with mandatory
// self-protection exclusions (such as the local admin console TCP port).
func BuildEffectiveBPF(userBPF string, excludeTCPPorts ...uint16) string {
	var guards []string
	for _, p := range excludeTCPPorts {
		if p > 0 {
			guards = append(guards, "not tcp port "+strconv.FormatUint(uint64(p), 10))
		}
	}
	userBPF = strings.TrimSpace(userBPF)
	if len(guards) == 0 {
		return userBPF
	}
	guardExpr := strings.Join(guards, " and ")
	if userBPF == "" {
		return guardExpr
	}
	return "(" + userBPF + ") and (" + guardExpr + ")"
}

// HomeNetMatcher classifies IPv4/IPv6 addresses against configured HomeNets CIDRs.
type HomeNetMatcher struct {
	prefixes []netip.Prefix
}

func NewHomeNetMatcher(cidrs []string) *HomeNetMatcher {
	m := &HomeNetMatcher{}
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			m.prefixes = append(m.prefixes, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			m.prefixes = append(m.prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return m
}

func (m *HomeNetMatcher) SuricataHomeNetExpr() string {
	if m == nil || len(m.prefixes) == 0 {
		return "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"
	}
	parts := make([]string, 0, len(m.prefixes))
	for _, p := range m.prefixes {
		parts = append(parts, p.String())
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (m *HomeNetMatcher) Classify(ipStr string) (canonical string, isInternal bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return strings.TrimSpace(ipStr), false
	}
	addr = addr.Unmap().WithZone("")
	canonical = addr.String()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return canonical, true
	}
	if m != nil {
		for _, p := range m.prefixes {
			if p.Contains(addr) {
				return canonical, true
			}
		}
	}
	return canonical, false
}

// ValidatePcapMagic checks the first 4 bytes of an uploaded stream against
// classic PCAP (microsecond/nanosecond, big/little endian) and PCAPNG Section Header Block.
func ValidatePcapMagic(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	magic := binary.BigEndian.Uint32(header[:4])
	switch magic {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a:
		return true
	default:
		return false
	}
}

// sanitizeEventAttributes extracts a bounded, privacy- and size-safe JSON object
// from a Shark ProtocolEvent without retaining huge raw binary buffers.
func sanitizeEventAttributes(ev *shark.Event) json.RawMessage {
	if ev == nil {
		return json.RawMessage("{}")
	}
	var fields map[string]any
	if ev.Status == "decoded" || ev.Status == "deferred" {
		_ = ev.VisitFields(func(borrowed map[string]any) error {
			if len(borrowed) > 0 {
				cleaned, _ := sanitizeValue(borrowed, 0).(map[string]any)
				fields = cleaned
			}
			return nil
		})
	}
	if len(fields) == 0 && len(ev.Fields) > 0 {
		cleaned, _ := sanitizeValue(ev.Fields, 0).(map[string]any)
		fields = cleaned
	}
	if len(fields) == 0 {
		return json.RawMessage("{}")
	}
	delete(fields, "Wire Field Ranges")
	b, err := json.Marshal(fields)
	if err != nil {
		return json.RawMessage("{}")
	}
	if len(b) <= model.MaxProtocolAttributesBytes {
		return json.RawMessage(b)
	}
	// Trim top-level keys deterministically if serialized JSON exceeds 8 KiB.
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	compact := map[string]any{"_truncated": true}
	for _, k := range keys {
		compact[k] = fields[k]
		candidate, err := json.Marshal(compact)
		if err != nil || len(candidate) > model.MaxProtocolAttributesBytes {
			delete(compact, k)
			break
		}
	}
	b, err = json.Marshal(compact)
	if err != nil {
		return json.RawMessage(`{"_truncated":true}`)
	}
	return json.RawMessage(b)
}

func sanitizeValue(v any, depth int) any {
	if depth > 4 {
		return "[nested]"
	}
	switch x := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return x
	case string:
		if len(x) > 256 {
			return x[:256] + "…"
		}
		return x
	case []byte:
		if len(x) <= 24 {
			return "0x" + hex.EncodeToString(x)
		}
		return fmt.Sprintf("[%d bytes]", len(x))
	case map[string]any:
		out := make(map[string]any, min(len(x), 24))
		keys := make([]string, 0, len(x))
		for k := range x {
			if k == "Wire Field Ranges" {
				continue
			}
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if len(keys) > 24 {
			keys = keys[:24]
		}
		for _, k := range keys {
			out[k] = sanitizeValue(x[k], depth+1)
		}
		return out
	case []any:
		limit := min(len(x), 12)
		out := make([]any, limit)
		for i := 0; i < limit; i++ {
			out[i] = sanitizeValue(x[i], depth+1)
		}
		return out
	case []map[string]any:
		limit := min(len(x), 8)
		out := make([]any, limit)
		for i := 0; i < limit; i++ {
			out[i] = sanitizeValue(x[i], depth+1)
		}
		return out
	case []string:
		limit := min(len(x), 16)
		out := make([]string, limit)
		for i := 0; i < limit; i++ {
			out[i] = sanitizeValue(x[i], depth+1).(string)
		}
		return out
	default:
		s := fmt.Sprint(v)
		if len(s) > 160 {
			return s[:160] + "…"
		}
		return s
	}
}

// BuildSyntheticTrialPcap generates an in-memory Ethernet PCAP containing both
// a UDP DNS query (pool.ppxxmr.com) and an established TCP HTTP POST conversation
// so operators can dry-run Suricata rules in the console even without an uploaded PCAP.
func BuildSyntheticTrialPcap() ([]byte, error) {
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return nil, err
	}
	base := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)

	writeRaw := func(ts time.Time, raw []byte) error {
		return w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     ts,
			CaptureLength: len(raw),
			Length:        len(raw),
		}, raw)
	}

	// 1. UDP DNS query for pool.ppxxmr.com
	dnsMsg, _ := hex.DecodeString("4a210100000100000000000004706f6f6c06707078786d7203636f6d0000010001")
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x02, 0x00, 0x00, 0x00, 0x01, 0x01},
		DstMAC:       []byte{0x02, 0x00, 0x00, 0x00, 0x02, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ipUDP := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Id:       10,
		SrcIP:    []byte{10, 20, 1, 15},
		DstIP:    []byte{10, 20, 0, 53},
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{SrcPort: 54321, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ipUDP)
	sb := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(sb, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ipUDP, udp, gopacket.Payload(dnsMsg)); err != nil {
		return nil, err
	}
	if err := writeRaw(base, append([]byte(nil), sb.Bytes()...)); err != nil {
		return nil, err
	}

	// 2. Established TCP HTTP request & response
	makeTCP := func(srcIP, dstIP []byte, sp, dp uint16, seq, ack uint32, syn, ackFlag, psh, fin bool, payload []byte) ([]byte, error) {
		ip := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Id:       20,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
		}
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(sp),
			DstPort: layers.TCPPort(dp),
			Seq:     seq,
			Ack:     ack,
			Window:  65535,
			SYN:     syn,
			ACK:     ackFlag,
			PSH:     psh,
			FIN:     fin,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		b := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			return nil, err
		}
		return append([]byte(nil), b.Bytes()...), nil
	}

	cIP, sIP := []byte{198, 51, 100, 44}, []byte{10, 20, 1, 15}
	cSeq, sSeq := uint32(1000), uint32(5000)
	synPkt, err := makeTCP(cIP, sIP, 51422, 80, cSeq, 0, true, false, false, false, nil)
	if err != nil {
		return nil, err
	}
	synAckPkt, err := makeTCP(sIP, cIP, 80, 51422, sSeq, cSeq+1, true, true, false, false, nil)
	if err != nil {
		return nil, err
	}
	cSeq++
	sSeq++
	ackPkt, err := makeTCP(cIP, sIP, 51422, 80, cSeq, sSeq, false, true, false, false, nil)
	if err != nil {
		return nil, err
	}
	httpBody := "z0=base64_decode('cHduZWQ=');"
	httpReq := []byte(fmt.Sprintf("POST /uploads/shell.php HTTP/1.1\r\nHost: demo.test\r\nUser-Agent: curl/8.4.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(httpBody), httpBody))
	reqPkt, err := makeTCP(cIP, sIP, 51422, 80, cSeq, sSeq, false, true, true, false, httpReq)
	if err != nil {
		return nil, err
	}
	cSeq += uint32(len(httpReq))
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
	respPkt, err := makeTCP(sIP, cIP, 80, 51422, sSeq, cSeq, false, true, true, false, httpResp)
	if err != nil {
		return nil, err
	}
	sSeq += uint32(len(httpResp))
	finPkt, err := makeTCP(cIP, sIP, 51422, 80, cSeq, sSeq, false, true, false, true, nil)
	if err != nil {
		return nil, err
	}

	for i, pkt := range [][]byte{synPkt, synAckPkt, ackPkt, reqPkt, respPkt, finPkt} {
		if err := writeRaw(base.Add(time.Duration(i+1)*10*time.Millisecond), pkt); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
