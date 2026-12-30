package sqlite_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/internal/ndr/store"
	_ "github.com/yaklang/firebreak/internal/ndr/store/sqlite"
)

func openTestStore(t *testing.T) store.Store {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ndr.sqlite3")
	st, err := store.Open(ctx, "sqlite://"+dbPath, store.Options{})
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("migrate sqlite store: %v", err)
	}
	// Migrate must be idempotent.
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("second migrate sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestConfigOptimisticLockAndRulesets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	cfg, err := st.Config().GetSensorConfig(ctx)
	if err != nil {
		t.Fatalf("get config: %v", err)
	}
	if cfg.Version != 1 || !cfg.EnableSuricata || !cfg.EnableSecVec {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	cfg.Interface = "eth0"
	cfg.HomeNets = []string{"10.20.0.0/16", "192.168.1.1"}
	cfg.UpdatedBy = "admin"
	saved, err := st.Config().SaveSensorConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("save config: %v", err)
	}
	if saved.Version != 2 || saved.HomeNets[1] != "192.168.1.1/32" {
		t.Fatalf("unexpected saved config: %+v", saved)
	}

	// Stale version must fail with ErrConflict.
	if _, err := st.Config().SaveSensorConfig(ctx, cfg); err != store.ErrConflict {
		t.Fatalf("expected ErrConflict on stale version, got %v", err)
	}

	// Builtin vs custom ruleset lifecycle.
	err = st.Config().UpsertRuleset(ctx, model.SuricataRuleset{
		ID:            "builtin-core",
		Name:          "内置核心规则",
		Kind:          model.RulesetBuiltin,
		Enabled:       true,
		PriorityOrder: 10,
		TotalRules:    5,
		ValidRules:    5,
		Content:       `alert tcp any any -> any any (msg:"builtin"; sid:100001; rev:1;)`,
	})
	if err != nil {
		t.Fatalf("upsert builtin ruleset: %v", err)
	}
	err = st.Config().UpsertRuleset(ctx, model.SuricataRuleset{
		ID:            "custom-1",
		Name:          "自定义规则",
		Kind:          model.RulesetCustom,
		Enabled:       true,
		PriorityOrder: 50,
		TotalRules:    1,
		ValidRules:    1,
		Content:       `alert dns any any -> any any (msg:"custom"; sid:900001; rev:1;)`,
	})
	if err != nil {
		t.Fatalf("upsert custom ruleset: %v", err)
	}

	redacted, err := st.Config().ListRulesets(ctx, false)
	if err != nil || len(redacted) != 2 || redacted[0].Content != "" {
		t.Fatalf("expected 2 redacted rulesets, got %+v (err=%v)", redacted, err)
	}
	if err := st.Config().DeleteRuleset(ctx, "builtin-core"); err != store.ErrNotFound {
		t.Fatalf("builtin ruleset must not be deletable, got %v", err)
	}
	if err := st.Config().DeleteRuleset(ctx, "custom-1"); err != nil {
		t.Fatalf("delete custom ruleset: %v", err)
	}
}

func TestIngestDedupPaginationTopologyAndCascadeDelete(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	baseNs := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC).UnixNano()
	bucketNs := (baseNs / int64(time.Minute)) * int64(time.Minute)

	// Create an offline PCAP job alongside live data.
	job := model.PcapJob{
		ID:          "job_test_1",
		Filename:    "sample.pcapng",
		StoragePath: "/tmp/sample.pcapng",
		SHA256:      "abc123",
		SizeBytes:   4096,
		Status:      model.JobCompleted,
		CreatedBy:   "admin",
		CreatedAtNs: baseNs,
	}
	if err := st.Config().CreatePcapJob(ctx, job); err != nil {
		t.Fatalf("create pcap job: %v", err)
	}

	var batch store.IngestBatch
	for i := 0; i < 7; i++ {
		ts := baseNs + int64(i)*int64(time.Second)
		cid := fmt.Sprintf("1:cid_%d", i)
		batch.Flows = append(batch.Flows, model.FlowRecord{
			ID:          fmt.Sprintf("fl_%02d", i),
			SourceID:    model.LiveSourceID,
			CommunityID: cid,
			Transport:   "tcp",
			AppProtocol: "http",
			SrcIP:       "198.51.100.20",
			SrcPort:     uint16(40000 + i),
			DstIP:       "10.20.1.15",
			DstPort:     80,
			DstInternal: true,
			Direction:   model.DirInbound,
			PacketsC2S:  10,
			PacketsS2C:  8,
			BytesC2S:    1200,
			BytesS2C:    3400,
			CloseReason: "fin",
			FirstSeenNs: ts - int64(50*time.Millisecond),
			LastSeenNs:  ts,
			DurationMs:  50,
		})
	}

	// Protocol events on fl_06
	batch.Events = append(batch.Events,
		model.ProtocolEvent{
			ID:          "ev_1",
			SourceID:    model.LiveSourceID,
			CommunityID: "1:cid_6",
			Transport:   "tcp",
			Protocol:    "http",
			Status:      "decoded",
			SrcIP:       "198.51.100.20",
			SrcPort:     40006,
			DstIP:       "10.20.1.15",
			DstPort:     80,
			Summary:     "POST /login.php HTTP/1.1",
			Attributes:  json.RawMessage(`{"method":"POST"}`),
			TimestampNs: baseNs + int64(6*time.Second),
		},
	)

	// Two alerts sharing (source_id, dedup_key, window_bucket) -> must merge into hit_count=3 and promote severity.
	batch.Alerts = append(batch.Alerts,
		model.DetectionAlert{
			ID:           "al_1",
			SourceID:     model.LiveSourceID,
			DedupKey:     "dedup_suri_1",
			WindowBucket: baseNs / int64(time.Minute),
			Detector:     model.DetectorSuricata,
			RuleID:       "1:3016009",
			RuleRev:      1,
			Title:        "Webshell POST",
			Category:     "shellcode-detect",
			Severity:     model.SeverityMedium,
			Confidence:   0.8,
			CommunityID:  "1:cid_6",
			Transport:    "tcp",
			AppProtocol:  "http",
			SrcIP:        "198.51.100.20",
			SrcPort:      40006,
			DstIP:        "10.20.1.15",
			DstPort:      80,
			HitCount:     1,
			Evidence:     json.RawMessage(`{"hit":1}`),
			FirstSeenNs:  baseNs + int64(time.Second),
			LastSeenNs:   baseNs + int64(time.Second),
		},
		model.DetectionAlert{
			ID:           "al_2",
			SourceID:     model.LiveSourceID,
			DedupKey:     "dedup_suri_1",
			WindowBucket: baseNs / int64(time.Minute),
			Detector:     model.DetectorSuricata,
			RuleID:       "1:3016009",
			RuleRev:      1,
			Title:        "Webshell POST",
			Category:     "shellcode-detect",
			Severity:     model.SeverityHigh,
			Confidence:   1.0,
			CommunityID:  "1:cid_6",
			Transport:    "tcp",
			AppProtocol:  "http",
			SrcIP:        "198.51.100.20",
			SrcPort:      40006,
			DstIP:        "10.20.1.15",
			DstPort:      80,
			HitCount:     2,
			Evidence:     json.RawMessage(`{"hit":3}`),
			FirstSeenNs:  baseNs + int64(5*time.Second),
			LastSeenNs:   baseNs + int64(5*time.Second),
		},
		// Separate job_test_1 alert to test source_id isolation.
		model.DetectionAlert{
			ID:           "al_job_1",
			SourceID:     job.ID,
			DedupKey:     "dedup_job_1",
			WindowBucket: baseNs / int64(time.Minute),
			Detector:     model.DetectorSecVec,
			RuleID:       "secvec:sqli",
			RuleRev:      1,
			Title:        "SQL Injection",
			Severity:     model.SeverityCritical,
			Confidence:   0.97,
			SrcIP:        "203.0.113.9",
			DstIP:        "10.20.1.15",
			DstPort:      80,
			HitCount:     1,
			FirstSeenNs:  baseNs,
			LastSeenNs:   baseNs,
		},
	)

	batch.Assets = []model.HostAsset{
		{
			SourceID:      model.LiveSourceID,
			IP:            "198.51.100.20",
			IsInternal:    false,
			Country:       "DE",
			AppProtocols:  []string{"http"},
			FlowsOutbound: 7,
			BytesOutbound: 8400,
			AlertCount:    1,
			FirstSeenNs:   baseNs,
			LastSeenNs:    baseNs + int64(6*time.Second),
		},
		{
			SourceID:      model.LiveSourceID,
			IP:            "10.20.1.15",
			IsInternal:    true,
			Country:       "LOCAL",
			OpenPorts:     []uint16{80, 443},
			AppProtocols:  []string{"http", "tls"},
			FlowsInbound:  7,
			BytesInbound:  8400,
			AlertCount:    1,
			FirstSeenNs:   baseNs,
			LastSeenNs:    baseNs + int64(6*time.Second),
		},
	}

	batch.Edges = []model.TopologyEdge{
		{
			SourceID:        model.LiveSourceID,
			SrcIP:           "198.51.100.20",
			DstIP:           "10.20.1.15",
			DstPort:         80,
			Transport:       "tcp",
			AppProtocol:     "http",
			Direction:       model.DirInbound,
			FlowCount:       7,
			PacketCount:     126,
			ByteCount:       32200,
			AlertCount:      1,
			MaxSeverityRank: 3,
			FirstSeenNs:     baseNs,
			LastSeenNs:      baseNs + int64(6*time.Second),
		},
	}

	batch.Rollups = []model.TrafficRollup1m{
		{
			SourceID:       model.LiveSourceID,
			BucketStartNs:  bucketNs,
			AppProtocol:    "http",
			FlowsCount:     7,
			PacketsCount:   126,
			BytesCount:     32200,
			EventsCount:    1,
			AlertsSuricata: 1,
		},
	}

	if err := st.Ingest().WriteBatch(ctx, batch); err != nil {
		t.Fatalf("write batch: %v", err)
	}

	// Verify keyset cursor pagination over 7 live flows with page size 3.
	var collected []string
	cursor := ""
	for pageNum := 0; pageNum < 4; pageNum++ {
		page, err := st.Query().ListFlows(ctx, model.FlowQuery{
			SourceID: model.LiveSourceID,
			Limit:    3,
			Cursor:   cursor,
		})
		if err != nil {
			t.Fatalf("list flows page %d: %v", pageNum, err)
		}
		if page.Total != 7 {
			t.Fatalf("expected total 7, got %d", page.Total)
		}
		for _, item := range page.Items {
			collected = append(collected, item.ID)
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if len(collected) != 7 || collected[0] != "fl_06" || collected[6] != "fl_00" {
		t.Fatalf("unexpected keyset flow order: %v", collected)
	}

	// Verify flow timeline lookup.
	tFlows, tEvents, err := st.Query().GetFlowTimeline(ctx, model.LiveSourceID, "1:cid_6", 50)
	if err != nil || len(tFlows) != 1 || len(tEvents) != 1 {
		t.Fatalf("unexpected flow timeline: flows=%d events=%d err=%v", len(tFlows), len(tEvents), err)
	}

	// Verify deduplicated alert hit_count=3 and severity=high.
	alertsPage, err := st.Query().ListAlerts(ctx, model.AlertQuery{SourceID: model.LiveSourceID})
	if err != nil || len(alertsPage.Items) != 1 {
		t.Fatalf("expected 1 deduplicated live alert, got %+v (err=%v)", alertsPage, err)
	}
	gotAlert := alertsPage.Items[0]
	if gotAlert.HitCount != 3 || gotAlert.Severity != model.SeverityHigh {
		t.Fatalf("expected hitCount=3 severity=high, got %+v", gotAlert)
	}

	// Dispose alert and verify banRuleId persistence.
	if err := st.Config().DisposeAlert(ctx, gotAlert.ID, model.AlertMitigated, "ban_xyz", "admin", baseNs+1000); err != nil {
		t.Fatalf("dispose alert: %v", err)
	}
	updatedAlert, err := st.Query().GetAlert(ctx, gotAlert.ID)
	if err != nil || updatedAlert.Status != model.AlertMitigated || updatedAlert.BanRuleID != "ban_xyz" {
		t.Fatalf("unexpected disposed alert: %+v (err=%v)", updatedAlert, err)
	}

	// Verify overview & topology.
	ov, err := st.Query().GetOverview(ctx, model.LiveSourceID, 0, 0)
	if err != nil || ov.FlowsTotal != 7 || ov.HostsTotal != 2 || ov.AlertsTotal != 1 {
		t.Fatalf("unexpected overview metrics: %+v (err=%v)", ov, err)
	}
	topo, err := st.Query().GetTopology(ctx, model.TopologyQuery{SourceID: model.LiveSourceID})
	if err != nil || len(topo.Nodes) != 2 || len(topo.Edges) != 1 {
		t.Fatalf("unexpected topology: %+v (err=%v)", topo, err)
	}

	// Cascade delete offline job must leave live data untouched.
	if err := st.Config().DeletePcapJobCascade(ctx, job.ID); err != nil {
		t.Fatalf("delete pcap job cascade: %v", err)
	}
	jobAlerts, err := st.Query().ListAlerts(ctx, model.AlertQuery{SourceID: job.ID})
	if err != nil || jobAlerts.Total != 0 {
		t.Fatalf("expected 0 alerts after cascade delete, got %+v (err=%v)", jobAlerts, err)
	}
	liveAlertsAfter, _ := st.Query().ListAlerts(ctx, model.AlertQuery{SourceID: model.LiveSourceID})
	if liveAlertsAfter.Total != 1 {
		t.Fatalf("live alerts must remain intact after job delete, got %d", liveAlertsAfter.Total)
	}
}
