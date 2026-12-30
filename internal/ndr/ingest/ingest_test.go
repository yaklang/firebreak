package ingest_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/yaklang/firebreak/internal/ndr"
	"github.com/yaklang/firebreak/internal/ndr/analyze"
	"github.com/yaklang/firebreak/internal/ndr/ingest"
	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/policy"
)

type capturedPacket struct {
	raw  []byte
	ci   gopacket.CaptureInfo
	link layers.LinkType
}

type tunnelUDPTestSource struct {
	id      string
	packets []capturedPacket
	mu      sync.Mutex
	running bool
}

func (s *tunnelUDPTestSource) ID() string              { return s.id }
func (s *tunnelUDPTestSource) Kind() ingest.SourceKind { return ingest.KindTunnelUDP }
func (s *tunnelUDPTestSource) Stop() error             { s.mu.Lock(); s.running = false; s.mu.Unlock(); return nil }
func (s *tunnelUDPTestSource) Descriptor() ingest.Descriptor {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	return ingest.Descriptor{
		ID:               s.id,
		Name:             "VXLAN UDP Mirror Test Source",
		Kind:             ingest.KindTunnelUDP,
		Capabilities:     ingest.CapabilityFlags(ingest.CapRawPackets | ingest.CapDecodedL7).Strings(),
		Running:          running,
		PrivilegedHelper: false,
	}
}

func (s *tunnelUDPTestSource) Start(ctx context.Context, sink ingest.Sink) error {
	session, err := sink.OpenPacketSession(ctx, ingest.PacketSessionOptions{
		SourceID:            s.id,
		ReplayClock:         false,
		EnableSuricata:      true,
		ExtendedTunnelDecap: true,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	for _, pkt := range s.packets {
		if err := session.FeedPacket(pkt.raw, pkt.ci, pkt.link); err != nil {
			_ = session.Close()
			return err
		}
	}
	if err := session.Close(); err != nil {
		return err
	}
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()
	return nil
}

type flowTelemetryTestSource struct {
	id   string
	flow model.FlowRecord
}

func (s *flowTelemetryTestSource) ID() string              { return s.id }
func (s *flowTelemetryTestSource) Kind() ingest.SourceKind { return ingest.KindFlowTelemetry }
func (s *flowTelemetryTestSource) Stop() error             { return nil }
func (s *flowTelemetryTestSource) Descriptor() ingest.Descriptor {
	return ingest.Descriptor{
		ID:           s.id,
		Name:         "NetFlow / IPFIX Test Source",
		Kind:         ingest.KindFlowTelemetry,
		Capabilities: ingest.CapabilityFlags(ingest.CapFlowMetadata).Strings(),
		Detail:       "5-tuple flow telemetry emitted directly through Sink",
	}
}
func (s *flowTelemetryTestSource) Start(ctx context.Context, sink ingest.Sink) error {
	f := s.flow
	f.SourceID = s.id
	sink.EmitFlow(s.id, f)
	sink.EmitSignal(s.id, analyze.Signal{
		Detector:    "flow_telemetry_test",
		RuleID:      "netflow:test_anomaly",
		Title:       "NetFlow 5-tuple 元数据测试信号",
		Category:    "流遥测异常",
		Severity:    model.SeverityMedium,
		Confidence:  0.8,
		SourceID:    s.id,
		Transport:   f.Transport,
		AppProtocol: f.AppProtocol,
		SrcIP:       f.SrcIP,
		SrcPort:     f.SrcPort,
		DstIP:       f.DstIP,
		DstPort:     f.DstPort,
		OccurredAt:  time.Now().UTC(),
		Summary:     "direct Sink EmitFlow/EmitSignal verified",
		Evidence:    json.RawMessage(`{"kind":"flow_telemetry"}`),
	})
	return nil
}

func buildTestAttackPcap(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 29, 9, 30, 0, 0, time.UTC)
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x02, 0x66, 0x77, 0x88, 0x99, 0xaa},
		EthernetType: layers.EthernetTypeIPv4,
	}
	writePkt := func(offset time.Duration, raw []byte) {
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     base.Add(offset),
			CaptureLength: len(raw),
			Length:        len(raw),
		}, raw); err != nil {
			t.Fatal(err)
		}
	}

	dnsPayload, _ := hex.DecodeString("4a210100000100000000000004706f6f6c06707078786d7203636f6d0000010001")
	ipDNS := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 1, SrcIP: []byte{10, 20, 1, 15}, DstIP: []byte{10, 20, 0, 53}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ipDNS)
	sb := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(sb, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ipDNS, udp, gopacket.Payload(dnsPayload)); err != nil {
		t.Fatal(err)
	}
	writePkt(0, append([]byte(nil), sb.Bytes()...))

	writeTCPConv := func(startOffset time.Duration, cIP, sIP []byte, cp, sp uint16, reqBytes, respBytes []byte) {
		makeSeg := func(src, dst []byte, sport, dport uint16, seq, ack uint32, syn, ackF, psh, fin bool, body []byte) []byte {
			ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 2, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolTCP}
			tcp := &layers.TCP{
				SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport),
				Seq: seq, Ack: ack, Window: 65535,
				SYN: syn, ACK: ackF, PSH: psh, FIN: fin,
			}
			_ = tcp.SetNetworkLayerForChecksum(ip)
			b := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(body)); err != nil {
				t.Fatal(err)
			}
			return append([]byte(nil), b.Bytes()...)
		}
		cSeq, sSeq := uint32(1000), uint32(9000)
		writePkt(startOffset, makeSeg(cIP, sIP, cp, sp, cSeq, 0, true, false, false, false, nil))
		writePkt(startOffset+time.Millisecond, makeSeg(sIP, cIP, sp, cp, sSeq, cSeq+1, true, true, false, false, nil))
		cSeq++
		sSeq++
		writePkt(startOffset+2*time.Millisecond, makeSeg(cIP, sIP, cp, sp, cSeq, sSeq, false, true, false, false, nil))
		if len(reqBytes) > 0 {
			writePkt(startOffset+3*time.Millisecond, makeSeg(cIP, sIP, cp, sp, cSeq, sSeq, false, true, true, false, reqBytes))
			cSeq += uint32(len(reqBytes))
		}
		if len(respBytes) > 0 {
			writePkt(startOffset+4*time.Millisecond, makeSeg(sIP, cIP, sp, cp, sSeq, cSeq, false, true, true, false, respBytes))
			sSeq += uint32(len(respBytes))
		}
		writePkt(startOffset+5*time.Millisecond, makeSeg(cIP, sIP, cp, sp, cSeq, sSeq, false, true, false, true, nil))
		writePkt(startOffset+6*time.Millisecond, makeSeg(sIP, cIP, sp, cp, sSeq, cSeq+1, false, true, false, true, nil))
	}

	httpReq := []byte("POST /admin/shell.php?id=1'%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\r\nHost: shop.demo.test\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 36\r\n\r\ncmd=base64_decode('c3lzdGVtKGlkKTs=');")
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK")
	writeTCPConv(20*time.Millisecond, []byte{198, 51, 100, 77}, []byte{10, 20, 1, 15}, 52100, 80, httpReq, httpResp)

	redisReq := []byte("*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$10\r\ndbfilename\r\n$9\r\nshell.php\r\n")
	redisResp := []byte("+OK\r\n")
	writeTCPConv(50*time.Millisecond, []byte{10, 20, 1, 15}, []byte{10, 20, 2, 99}, 53100, 6379, redisReq, redisResp)
	return buf.Bytes()
}

func readPackets(t *testing.T, pcapBytes []byte) []capturedPacket {
	t.Helper()
	r, err := pcapgo.NewReader(bytes.NewReader(pcapBytes))
	if err != nil {
		t.Fatalf("open pcap reader: %v", err)
	}
	link := r.LinkType()
	var out []capturedPacket
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		out = append(out, capturedPacket{raw: append([]byte(nil), data...), ci: ci, link: link})
	}
	if len(out) == 0 {
		t.Fatal("no packets parsed from test pcap")
	}
	return out
}

func TestExternalIngestSourcesEmitThroughSink(t *testing.T) {
	ctx := context.Background()
	mgr, err := ndr.Open(ctx, ndr.Options{Directory: t.TempDir()})
	if err != nil {
		t.Fatalf("open manager: %v", err)
	}
	defer mgr.Close()

	reg := mgr.SourceRegistry()
	if reg == nil {
		t.Fatal("nil source registry")
	}
	supported := reg.SupportedKinds()
	wantKinds := []ingest.SourceKind{
		ingest.KindLocalHelper,
		ingest.KindOfflinePcap,
		ingest.KindTunnelUDP,
		ingest.KindRemoteAgent,
		ingest.KindHTTPMirror,
		ingest.KindFlowTelemetry,
		ingest.KindExternalEvent,
	}
	seenKinds := map[ingest.SourceKind]bool{}
	for _, k := range supported {
		seenKinds[k] = true
	}
	for _, k := range wantKinds {
		if !seenKinds[k] {
			t.Fatalf("supported kinds missing %q: %+v", k, supported)
		}
	}

	pkts := readPackets(t, buildTestAttackPcap(t))
	tunnelID := "tunnel_vxlan_test"
	tunnelSrc := &tunnelUDPTestSource{id: tunnelID, packets: pkts}
	reg.RegisterFactory(ingest.KindTunnelUDP, func(cfg json.RawMessage) (ingest.Source, error) {
		var parsed struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(cfg, &parsed)
		if parsed.ID != "" {
			tunnelSrc.id = parsed.ID
		}
		return tunnelSrc, nil
	})
	created, err := reg.CreateSource(ingest.KindTunnelUDP, json.RawMessage(`{"id":"`+tunnelID+`"}`))
	if err != nil {
		t.Fatalf("create custom tunnel source from factory: %v", err)
	}
	tunnelID = created.ID()
	if err := mgr.RegisterSource(ctx, created, true); err != nil {
		t.Fatalf("register/start tunnel source: %v", err)
	}

	flowID := "flow_netflow_test"
	flowSrc := &flowTelemetryTestSource{
		id: flowID,
		flow: model.FlowRecord{
			Transport:   "tcp",
			AppProtocol: "redis",
			SrcIP:       "10.20.1.15",
			SrcPort:     55222,
			DstIP:       "10.20.2.200",
			DstPort:     6379,
			PacketsC2S:  4,
			PacketsS2C:  4,
			BytesC2S:    240,
			BytesS2C:    320,
			FirstSeenNs: time.Now().UTC().Add(-time.Second).UnixNano(),
			LastSeenNs:  time.Now().UTC().UnixNano(),
		},
	}
	if err := mgr.RegisterSource(ctx, flowSrc, true); err != nil {
		t.Fatalf("register/start flow telemetry source: %v", err)
	}

	if err := mgr.Flush(ctx); err != nil {
		t.Fatalf("flush telemetry: %v", err)
	}

	// Tunnel UDP source should yield flows, L7 events, Suricata + SecVec alerts and topology edges.
	flows, err := mgr.Store().Query().ListFlows(ctx, model.FlowQuery{SourceID: tunnelID, Limit: 50})
	if err != nil || len(flows.Items) < 2 {
		t.Fatalf("expected tunnel flows >= 2, got %+v (err=%v)", flows, err)
	}
	httpFlows, err := mgr.Store().Query().ListFlows(ctx, model.FlowQuery{SourceID: tunnelID, AppProtocol: "http", Limit: 10})
	if err != nil || len(httpFlows.Items) == 0 {
		t.Fatalf("expected decoded http flow from tunnel source, got %+v (err=%v)", httpFlows, err)
	}
	_, events, err := mgr.Store().Query().GetFlowTimeline(ctx, tunnelID, httpFlows.Items[0].CommunityID, 20)
	if err != nil || len(events) == 0 {
		t.Fatalf("expected L7 protocol events from tunnel source, got %d (err=%v)", len(events), err)
	}
	alerts, err := mgr.Store().Query().ListAlerts(ctx, model.AlertQuery{SourceID: tunnelID, Limit: 50})
	if err != nil {
		t.Fatalf("list tunnel alerts: %v", err)
	}
	detectors := map[string]bool{}
	for _, a := range alerts.Items {
		detectors[a.Detector] = true
	}
	if !detectors[model.DetectorSuricata] {
		t.Fatalf("expected Suricata alert from tunnel source, got %+v", alerts.Items)
	}
	if policy.SecVecHTTPEnabled && !detectors[model.DetectorSecVec] {
		t.Fatalf("expected SecVec alert from tunnel source, got %+v", alerts.Items)
	}
	topo, err := mgr.Store().Query().GetTopology(ctx, model.TopologyQuery{SourceID: tunnelID})
	if err != nil || len(topo.Nodes) < 2 || len(topo.Edges) < 2 {
		t.Fatalf("expected topology nodes>=2 edges>=2, got %+v (err=%v)", topo, err)
	}

	// Flow telemetry source should persist 5-tuple flow + signal-driven alert + topology edge directly.
	netFlows, err := mgr.Store().Query().ListFlows(ctx, model.FlowQuery{SourceID: flowID, Limit: 10})
	if err != nil || len(netFlows.Items) != 1 {
		t.Fatalf("expected 1 flow telemetry flow, got %+v (err=%v)", netFlows, err)
	}
	if netFlows.Items[0].DstPort != 6379 || netFlows.Items[0].AppProtocol != "redis" {
		t.Fatalf("unexpected flow telemetry record: %+v", netFlows.Items[0])
	}
	flowAlerts, err := mgr.Store().Query().ListAlerts(ctx, model.AlertQuery{SourceID: flowID, Limit: 10})
	if err != nil || len(flowAlerts.Items) == 0 {
		t.Fatalf("expected direct Sink EmitSignal alert, got %+v (err=%v)", flowAlerts, err)
	}
	netTopo, err := mgr.Store().Query().GetTopology(ctx, model.TopologyQuery{SourceID: flowID})
	if err != nil || len(netTopo.Edges) == 0 {
		t.Fatalf("expected flow telemetry topology edge, got %+v (err=%v)", netTopo, err)
	}

	st, err := mgr.Status(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if len(st.DataSources) < 3 {
		t.Fatalf("expected registered data source descriptors for live+tunnel+flow, got %+v", st.DataSources)
	}
	if len(st.SupportedSourceKinds) < len(wantKinds) {
		t.Fatalf("expected supported source kinds, got %+v", st.SupportedSourceKinds)
	}
	if st.CapturePrivilege.Mode == "" {
		t.Fatalf("expected capturePrivilege probe report, got %+v", st.CapturePrivilege)
	}
}
