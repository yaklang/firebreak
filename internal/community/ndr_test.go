package community

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/internal/ndr"
	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/internal/uilang"
)

func TestNDRConsoleEndpointsRBACAndBanLinkage(t *testing.T) {
	c := newTestConsole(t, t.TempDir())

	// Configure an active site so IP access list linkage is active.
	if err := c.App.Apply(contracts.Policy{
		Revision: c.App.Current().Revision,
		Site:     "shop.demo.test",
		Mode:     contracts.WAF,
		Origin:   "http://127.0.0.1:18080",
		Enforce:  true,
	}); err != nil {
		t.Fatalf("apply site policy: %v", err)
	}
	if err := c.srv.activateAccess("shop.demo.test"); err != nil {
		t.Fatalf("activate site access: %v", err)
	}

	// Create a monitor user to verify RBAC boundaries.
	c.call(c.admin, "user", map[string]string{
		"name":     "auditor",
		"role":     "monitor",
		"password": "monitor-password-123",
		"action":   "add",
	}, 200)
	monitor := c.login(map[string]string{"name": "auditor", "password": "monitor-password-123"})

	// 1. Both admin and monitor can read /local/ndr/status.
	var st ndr.SensorRuntimeStatus
	if err := json.Unmarshal(c.call(monitor, "ndr/status", nil, 200), &st); err != nil {
		t.Fatalf("unmarshal ndr/status: %v", err)
	}
	if st.Driver != "sqlite" || st.ActiveRules == 0 {
		t.Fatalf("unexpected ndr status: %+v", st)
	}

	// 2. Monitor cannot mutate NDR config or rulesets (403), admin can (200).
	nextCfg := st.Config
	nextCfg.HomeNets = []string{"10.20.0.0/16"}
	c.call(monitor, "ndr/config", nextCfg, 403)
	c.call(c.admin, "ndr/config", nextCfg, 200)

	c.call(monitor, "ndr/ruleset", map[string]any{
		"action":  "upsert",
		"name":    "不允许写入",
		"enabled": true,
		"content": `alert dns any any -> any any (msg:"x"; sid:9800001; rev:1;)`,
	}, 403)
	c.call(c.admin, "ndr/ruleset", map[string]any{
		"action":  "upsert",
		"name":    "自定义防护规则",
		"enabled": true,
		"content": `alert http any any -> any any (msg:"Custom Shell POST"; flow:established,to_server; http.uri; content:"shell.php"; sid:9800002; rev:1;)`,
	}, 200)

	// Monitor sees custom ruleset metadata without raw rule source.
	var monitorRules []model.SuricataRuleset
	if err := json.Unmarshal(c.call(monitor, "ndr/rulesets", nil, 200), &monitorRules); err != nil {
		t.Fatalf("unmarshal monitor rulesets: %v", err)
	}
	foundCustom := false
	for _, rs := range monitorRules {
		if rs.Kind == model.RulesetCustom {
			foundCustom = true
			if rs.Content != "" {
				t.Fatalf("monitor role must not receive custom rule source, got %q", rs.Content)
			}
		}
	}
	if !foundCustom {
		t.Fatal("expected custom ruleset in list")
	}

	// Monitor CAN execute sandbox rule trials.
	var trial ndr.RulesetTrialResult
	if err := json.Unmarshal(c.call(monitor, "ndr/ruleset-trial", map[string]any{
		"content": `alert dns any any -> any any (msg:"Trial Mining"; dns.query; content:"ppxxmr.com"; nocase; sid:9800003; rev:1;)`,
	}, 200), &trial); err != nil {
		t.Fatalf("unmarshal ruleset-trial: %v", err)
	}
	if trial.ValidRules != 1 || len(trial.Alerts) == 0 {
		t.Fatalf("expected sandbox trial match, got %+v", trial)
	}

	// 3. Upload synthetic PCAP via multipart/form-data.
	samplePcap, err := ndr.BuildSyntheticTrialPcap()
	if err != nil {
		t.Fatalf("build sample pcap: %v", err)
	}
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, err := mw.CreateFormFile("file", "incident-trace.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(samplePcap); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	// Monitor rejected on upload (403).
	monReq := httptest.NewRequest("POST", "/local/ndr/pcaps", bytes.NewReader(mpBuf.Bytes()))
	monReq.Header.Set("Authorization", "Bearer "+monitor)
	monReq.Header.Set("Content-Type", mw.FormDataContentType())
	monRec := httptest.NewRecorder()
	c.ServeHTTP(monRec, monReq)
	if monRec.Code != 403 {
		t.Fatalf("expected 403 for monitor pcap upload, got %d", monRec.Code)
	}

	admReq := httptest.NewRequest("POST", "/local/ndr/pcaps", bytes.NewReader(mpBuf.Bytes()))
	admReq.Header.Set("Authorization", "Bearer "+c.admin)
	admReq.Header.Set("Content-Type", mw.FormDataContentType())
	admRec := httptest.NewRecorder()
	c.ServeHTTP(admRec, admReq)
	if admRec.Code != 200 {
		t.Fatalf("expected 200 for admin pcap upload, got %d: %s", admRec.Code, admRec.Body)
	}
	var uploadedJob model.PcapJob
	if err := json.Unmarshal(admRec.Body.Bytes(), &uploadedJob); err != nil {
		t.Fatal(err)
	}

	// Wait for replay job completion.
	deadline := time.Now().Add(10 * time.Second)
	var finished bool
	for time.Now().Before(deadline) {
		var jobs []model.PcapJob
		_ = json.Unmarshal(c.call(monitor, "ndr/pcaps", nil, 200), &jobs)
		for _, j := range jobs {
			if j.ID == uploadedJob.ID && j.Status == model.JobCompleted {
				finished = true
				break
			}
		}
		if finished {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !finished {
		t.Fatal("uploaded pcap job did not reach completed status")
	}

	// 4. Query overview, flows, flow-detail, topology, and alerts for this job.
	var ov model.OverviewMetrics
	if err := json.Unmarshal(c.call(monitor, "ndr/overview", map[string]any{"sourceId": uploadedJob.ID}, 200), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.FlowsTotal < 2 || ov.AlertsTotal < 2 {
		t.Fatalf("unexpected overview for job: %+v", ov)
	}

	var flowsPage model.Page[model.FlowRecord]
	if err := json.Unmarshal(c.call(monitor, "ndr/flows", map[string]any{"sourceId": uploadedJob.ID}, 200), &flowsPage); err != nil {
		t.Fatal(err)
	}
	if len(flowsPage.Items) == 0 {
		t.Fatal("expected flows for job")
	}

	c.call(monitor, "ndr/flow-detail", map[string]any{
		"sourceId":    uploadedJob.ID,
		"communityId": flowsPage.Items[0].CommunityID,
	}, 200)
	c.call(monitor, "ndr/topology", map[string]any{"sourceId": uploadedJob.ID}, 200)

	var alertsPage model.Page[model.DetectionAlert]
	if err := json.Unmarshal(c.call(monitor, "ndr/alerts", map[string]any{"sourceId": uploadedJob.ID}, 200), &alertsPage); err != nil {
		t.Fatal(err)
	}
	var externalAlert *model.DetectionAlert
	for i := range alertsPage.Items {
		if alertsPage.Items[i].SrcIP == "198.51.100.44" {
			externalAlert = &alertsPage.Items[i]
			break
		}
	}
	if externalAlert == nil {
		t.Fatalf("expected alert from 198.51.100.44, got %+v", alertsPage.Items)
	}

	// 5. Ban source IP from NDR alert -> verify ip_access blocks 198.51.100.44!
	var disposed model.DetectionAlert
	if err := json.Unmarshal(c.call(c.admin, "ndr/alert-dispose", map[string]any{
		"id":      externalAlert.ID,
		"ban":     true,
		"minutes": 30,
	}, 200), &disposed); err != nil {
		t.Fatal(err)
	}
	if disposed.Status != model.AlertMitigated || disposed.BanRuleID == "" {
		t.Fatalf("expected mitigated alert with banRuleId, got %+v", disposed)
	}
	denied, allowed := c.srv.access.decide("shop.demo.test", "198.51.100.44")
	if !denied || allowed {
		t.Fatalf("expected 198.51.100.44 to be denied by ip_access, got denied=%v allowed=%v", denied, allowed)
	}

	// 6. Verify AI patrol summary includes NDR section without leaking raw IP.
	patrolText, err := c.srv.summary(context.Background(), uilang.Chinese)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(patrolText, "NDR 旁路传感器") || strings.Contains(patrolText, "198.51.100.44") {
		t.Fatalf("unexpected patrol summary text: %s", patrolText)
	}
}
