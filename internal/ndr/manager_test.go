package ndr_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"

	"github.com/yaklang/firebreak/internal/ndr"
	"github.com/yaklang/firebreak/internal/ndr/analyze"
	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/policy"
)

// stubFlowAnalyzer verifies that external Phase-2+ Analyzer plugins mount cleanly via SPI.
type stubFlowAnalyzer struct{}

func (stubFlowAnalyzer) ID() string                 { return "ext.stub_flow" }
func (stubFlowAnalyzer) Scopes() analyze.ScopeMask  { return analyze.ScopeFlow }
func (stubFlowAnalyzer) Close() error               { return nil }
func (stubFlowAnalyzer) Stats() analyze.AnalyzerStats { return analyze.AnalyzerStats{ID: "ext.stub_flow"} }
func (stubFlowAnalyzer) AnalyzeProtocolEvent(_ context.Context, _ string, _ *shark.Event) ([]analyze.Signal, error) {
	return nil, nil
}
func (stubFlowAnalyzer) OnTick(_ context.Context, _ time.Time) ([]analyze.Signal, error) {
	return nil, nil
}
func (stubFlowAnalyzer) AnalyzeFlow(_ context.Context, sourceID string, fr *shark.FlowRecord) ([]analyze.Signal, error) {
	if fr.DstPort == 6379 {
		return []analyze.Signal{{
			Detector:    "ext.stub_flow",
			RuleID:      "ext:redis_port",
			Title:       "扩展分析器命中 Redis 流量",
			Category:    "扩展检测验证",
			Severity:    model.SeverityMedium,
			Confidence:  0.9,
			SourceID:    sourceID,
			CommunityID: fr.CommunityID,
			Transport:   fr.Transport,
			AppProtocol: fr.ApplicationProtocol,
			SrcIP:       fr.SrcIP,
			SrcPort:     fr.SrcPort,
			DstIP:       fr.DstIP,
			DstPort:     fr.DstPort,
			OccurredAt:  time.Unix(0, fr.LastSeenNs).UTC(),
			Summary:     "SPI flow analyzer verified",
			Evidence:    json.RawMessage(`{"spi":true}`),
		}}, nil
	}
	return nil, nil
}

func buildMultiAttackPcap(t *testing.T) []byte {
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

	// 1. DNS query for pool.ppxxmr.com -> triggers builtin-dns-mining SID 9102001 & Shark DNS decoder
	dnsPayload, _ := hex.DecodeString("4a210100000100000000000004706f6f6c06707078786d7203636f6d0000010001")
	ipDNS := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 1, SrcIP: []byte{10, 20, 1, 15}, DstIP: []byte{10, 20, 0, 53}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ipDNS)
	sb := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(sb, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ipDNS, udp, gopacket.Payload(dnsPayload)); err != nil {
		t.Fatal(err)
	}
	writePkt(0, append([]byte(nil), sb.Bytes()...))

	// Helper to write a complete TCP conversation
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

	// 2. HTTP Caidao Webshell POST + SQLi query -> triggers Suricata SID 9101001 AND SecVec HTTP analyzer!
	httpReq := []byte("POST /admin/shell.php?id=1'%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\r\nHost: shop.demo.test\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 36\r\n\r\ncmd=base64_decode('c3lzdGVtKGlkKTs=');")
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK")
	writeTCPConv(20*time.Millisecond, []byte{198, 51, 100, 77}, []byte{10, 20, 1, 15}, 52100, 80, httpReq, httpResp)

	// 3. Redis CONFIG SET exploitation -> triggers Suricata SID 9103002 AND our stubFlowAnalyzer SPI!
	redisReq := []byte("*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$10\r\ndbfilename\r\n$9\r\nshell.php\r\n")
	redisResp := []byte("+OK\r\n")
	writeTCPConv(50*time.Millisecond, []byte{10, 20, 1, 15}, []byte{10, 20, 2, 99}, 53100, 6379, redisReq, redisResp)

	return buf.Bytes()
}

func TestManagerSinglePassReplayRulesetsAndSPI(t *testing.T) {
	ctx := context.Background()
	mgr, err := ndr.Open(ctx, ndr.Options{
		Directory:        t.TempDir(),
		ExcludeTCPPorts:  []uint16{29080},
		ExtraAnalyzers:   []analyze.Analyzer{stubFlowAnalyzer{}},
		LiveSecVecSample: 0,
	})
	if err != nil {
		t.Fatalf("open ndr manager: %v", err)
	}
	defer mgr.Close()

	// 1. Verify all 4 built-in Suricata rulesets compiled with 0 invalid rules.
	rulesets, err := mgr.Store().Config().ListRulesets(ctx, false)
	if err != nil || len(rulesets) != 4 {
		t.Fatalf("expected 4 builtin rulesets, got %d (err=%v)", len(rulesets), err)
	}
	totalValid := 0
	for _, rs := range rulesets {
		if rs.InvalidRules != 0 || rs.ValidRules == 0 {
			t.Fatalf("builtin ruleset %s has invalid rules: %+v", rs.ID, rs)
		}
		totalValid += rs.ValidRules
	}
	st, err := mgr.Status(ctx)
	if err != nil || st.ActiveRules != totalValid {
		t.Fatalf("expected activeRules=%d, got status=%+v (err=%v)", totalValid, st, err)
	}

	// 2. Import synthetic multi-attack PCAP and wait for completion.
	pcapBytes := buildMultiAttackPcap(t)
	job, err := mgr.ImportPcap(ctx, "multi-attack.pcap", bytes.NewReader(pcapBytes), "admin")
	if err != nil {
		t.Fatalf("import pcap: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	var doneJob model.PcapJob
	for time.Now().Before(deadline) {
		doneJob, err = mgr.Store().Config().GetPcapJob(ctx, job.ID)
		if err != nil {
			t.Fatalf("get pcap job: %v", err)
		}
		if doneJob.Status == model.JobCompleted || doneJob.Status == model.JobFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if doneJob.Status != model.JobCompleted {
		t.Fatalf("pcap job did not complete cleanly: %+v", doneJob)
	}
	if doneJob.FlowsTotal < 3 || doneJob.EventsTotal < 2 || doneJob.AlertsTotal < 3 {
		t.Fatalf("expected single-pass flows>=3 events>=2 alerts>=3, got %+v", doneJob)
	}

	// 3. Verify Suricata, SecVec, and custom SPI Analyzer all emitted alerts in one pass!
	alertsPage, err := mgr.Store().Query().ListAlerts(ctx, model.AlertQuery{SourceID: job.ID, Limit: 50})
	if err != nil {
		t.Fatalf("list job alerts: %v", err)
	}
	detectorsSeen := map[string]bool{}
	for _, a := range alertsPage.Items {
		detectorsSeen[a.Detector] = true
		if a.CommunityID == "" {
			t.Errorf("alert %s (%s) missing CommunityID", a.RuleID, a.Detector)
		}
	}
	if !detectorsSeen[model.DetectorSuricata] {
		t.Fatalf("expected suricata alerts, got %+v", alertsPage.Items)
	}
	if policy.SecVecHTTPEnabled && !detectorsSeen[model.DetectorSecVec] {
		t.Fatalf("expected secvec HTTP alert, got %+v", alertsPage.Items)
	}
	if !detectorsSeen["ext.stub_flow"] {
		t.Fatalf("expected custom SPI analyzer alert, got %+v", alertsPage.Items)
	}

	// 4. Verify Flows, ProtocolEvent timeline join by CommunityID, Topology, and Overview.
	flowsPage, err := mgr.Store().Query().ListFlows(ctx, model.FlowQuery{SourceID: job.ID, AppProtocol: "http"})
	if err != nil || len(flowsPage.Items) == 0 {
		t.Fatalf("expected decoded http flow, got %+v (err=%v)", flowsPage, err)
	}
	_, timelineEvents, err := mgr.Store().Query().GetFlowTimeline(ctx, job.ID, flowsPage.Items[0].CommunityID, 20)
	if err != nil || len(timelineEvents) == 0 {
		t.Fatalf("expected L7 HTTP events joined via CommunityID, got %d (err=%v)", len(timelineEvents), err)
	}

	topo, err := mgr.Store().Query().GetTopology(ctx, model.TopologyQuery{SourceID: job.ID})
	if err != nil || len(topo.Nodes) < 3 || len(topo.Edges) < 3 {
		t.Fatalf("expected topology graph nodes>=3 edges>=3, got %+v (err=%v)", topo, err)
	}

	// 5. Test custom ruleset upsert + hot reload + sandbox trial.
	_, err = mgr.Rulesets().ApplyEdit(ctx, ndr.RulesetEdit{
		Action:  "upsert",
		Name:    "自定义测试规则",
		Enabled: true,
		Content: `alert http any any -> any any (msg:"Custom Shell URI"; flow:established,to_server; http.uri; content:"/admin/shell.php"; sid:9900001; rev:1;)`,
	}, mgr.HomeNetExpr(), "admin")
	if err != nil {
		t.Fatalf("upsert custom ruleset: %v", err)
	}

	trialRes, err := mgr.Rulesets().RunTrial(ctx, ndr.RulesetTrialRequest{
		Content:   `alert http any any -> any any (msg:"Trial Match"; flow:established,to_server; http.uri; content:"shell.php"; sid:9900002; rev:1;)`,
		PcapJobID: job.ID,
	}, mgr.HomeNetExpr())
	if err != nil || trialRes.ValidRules != 1 || len(trialRes.Alerts) == 0 {
		t.Fatalf("unexpected sandbox trial result: %+v (err=%v)", trialRes, err)
	}

	// Also test built-in synthetic sample trial (no PcapJobID).
	synthRes, err := mgr.Rulesets().RunTrial(ctx, ndr.RulesetTrialRequest{
		Content: `alert dns any any -> any any (msg:"Trial DNS"; dns.query; content:"ppxxmr.com"; nocase; sid:9900003; rev:1;)`,
	}, mgr.HomeNetExpr())
	if err != nil || len(synthRes.Alerts) == 0 {
		t.Fatalf("expected synthetic trial match, got %+v (err=%v)", synthRes, err)
	}

	// 6. Verify PatrolSummary contains zero raw IP addresses.
	summaryZH := mgr.PatrolSummary(ctx, false)
	summaryEN := mgr.PatrolSummary(ctx, true)
	if summaryZH == "" || summaryEN == "" {
		t.Fatalf("empty patrol summary: zh=%q en=%q", summaryZH, summaryEN)
	}
	for _, secret := range []string{"198.51.100.77", "10.20.1.15", "ppxxmr.com", "shell.php"} {
		if strings.Contains(summaryZH, secret) || strings.Contains(summaryEN, secret) {
			t.Fatalf("patrol summary leaked raw traffic token %q", secret)
		}
	}

	// 7. Regression: failed live capture startup (missing CAP_NET_RAW or invalid NIC)
	// must never deadlock m.liveMu or block subsequent Status() calls, and must roll back Config.Enabled.
	curCfg, err := mgr.Store().Config().GetSensorConfig(ctx)
	if err != nil {
		t.Fatalf("get sensor config: %v", err)
	}
	curCfg.Enabled = true
	curCfg.Interface = "nonexistent_ndr_iface0"
	revertedCfg, capErr := mgr.ApplyConfig(ctx, curCfg, "admin")
	if capErr == nil {
		t.Fatalf("expected live capture startup error on nonexistent interface")
	}
	if revertedCfg.Enabled {
		t.Fatalf("expected failed capture ApplyConfig to roll back Enabled=false, got %+v", revertedCfg)
	}
	postFailStatus, err := mgr.Status(ctx)
	if err != nil || postFailStatus.LiveRunning || postFailStatus.Config.Enabled || postFailStatus.LastError == "" {
		t.Fatalf("unexpected post-failure status: %+v (err=%v)", postFailStatus, err)
	}
}
