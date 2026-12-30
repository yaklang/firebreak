package community

import (
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/firebreak/internal/ndr"
	"github.com/yaklang/firebreak/internal/ndr/model"
)

func parsePortFromAddr(addr string) []uint16 {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return nil
	}
	return []uint16{uint16(p)}
}

func (s *server) ndrSummaryBadge(ctx context.Context) map[string]any {
	if s.ndr == nil {
		return nil
	}
	st, err := s.ndr.Status(ctx)
	if err != nil {
		return nil
	}
	var openAlerts int64
	if page, qErr := s.ndr.Store().Query().ListAlerts(ctx, model.AlertQuery{
		SourceID: model.LiveSourceID,
		Status:   model.AlertOpen,
		Limit:    1,
	}); qErr == nil {
		openAlerts = page.Total
	}
	return map[string]any{
		"liveRunning": st.LiveRunning,
		"activeRules": st.ActiveRules,
		"openAlerts":  openAlerts,
	}
}

// ndrAutoBan implements ndr.AutoBanHook for live external high-severity alerts
// when an active controllable site is connected.
func (s *server) ndrAutoBan(ctx context.Context, alert model.DetectionAlert, minutes int) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(alert.SrcIP))
	if err != nil || !addr.Unmap().IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() {
		return "", errors.New("仅允许自动封禁公网单播地址")
	}
	site, err := s.policySite(ctx)
	if err != nil || site == "" {
		return "", errors.New("当前无可执行入口封禁策略的在线站点")
	}

	bCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	s.access.write.Lock()
	defer s.access.write.Unlock()

	if entry, ok := s.access.match(site, alert.SrcIP); ok {
		if entry.rule.Kind == "allow" {
			return "", errors.New("该地址在白名单中，跳过自动封禁")
		}
		return entry.rule.ID, nil
	}

	reason := "NDR 自动联动: " + strings.TrimSpace(alert.Title)
	if r := []rune(reason); len(r) > 120 {
		reason = string(r[:119]) + "…"
	}
	if minutes <= 0 {
		minutes = 30
	}
	q := accessEdit{
		Action:  "add",
		Kind:    "deny",
		Source:  "ndr-auto",
		Address: alert.SrcIP,
		Minutes: minutes,
		Reason:  reason,
	}
	if _, err := s.applyAccess(bCtx, site, q, "NDR 联动"); err != nil {
		return "", err
	}
	if entry, ok := s.access.match(site, alert.SrcIP); ok && entry.rule.Kind == "deny" {
		return entry.rule.ID, nil
	}
	return "", nil
}

func (s *server) ndrManualBan(ctx context.Context, alert model.DetectionAlert, minutes int, reason, actor string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	site, err := s.policySite(ctx)
	if err != nil {
		return "", err
	}
	s.access.write.Lock()
	defer s.access.write.Unlock()

	if entry, ok := s.access.match(site, alert.SrcIP); ok && entry.rule.Kind == "deny" {
		return entry.rule.ID, nil
	}

	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "NDR 告警处置: " + strings.TrimSpace(alert.Title)
	}
	if r := []rune(reason); len(r) > 120 {
		reason = string(r[:119]) + "…"
	}
	if minutes < 0 || minutes > 525600 {
		return "", errors.New("请核对封禁有效期")
	}
	q := accessEdit{
		Site:    site,
		Action:  "add",
		Kind:    "deny",
		Source:  "ndr",
		Address: alert.SrcIP,
		Minutes: minutes,
		Reason:  reason,
		Confirm: true,
	}
	if _, err := s.applyAccess(ctx, site, q, actor); err != nil {
		return "", err
	}
	if entry, ok := s.access.match(site, alert.SrcIP); ok && entry.rule.Kind == "deny" {
		return entry.rule.ID, nil
	}
	return "", nil
}

func ndrPeriodSinceNs(sourceID, period string, explicitSinceNs int64) int64 {
	if explicitSinceNs > 0 {
		return explicitSinceNs
	}
	if sourceID != "" && sourceID != model.LiveSourceID {
		return 0
	}
	now := time.Now().UTC()
	switch strings.TrimSpace(period) {
	case "1h":
		return now.Add(-time.Hour).UnixNano()
	case "6h":
		return now.Add(-6 * time.Hour).UnixNano()
	case "7d":
		return now.Add(-7 * 24 * time.Hour).UnixNano()
	case "all":
		return 0
	default:
		return now.Add(-24 * time.Hour).UnixNano()
	}
}

func (s *server) handleNDR(ctx context.Context, w http.ResponseWriter, r *http.Request, key string, u user) (any, error) {
	if s.ndr == nil {
		return nil, errors.New("本机 NDR 模块未初始化")
	}
	w.Header().Set("Cache-Control", "no-store")

	switch key {
	case "GET ndr/status":
		return s.ndr.Status(ctx)

	case "POST ndr/config":
		var cfg model.SensorConfig
		if !decode(w, r, &cfg) {
			return nil, errAlreadyResponded
		}
		return s.ndr.ApplyConfig(ctx, cfg, u.Name)

	case "GET ndr/pcaps":
		return s.ndr.Store().Config().ListPcapJobs(ctx, 50)

	case "POST ndr/pcaps":
		return s.uploadNDRPcap(ctx, w, r, u.Name)

	case "POST ndr/pcap-delete":
		var q struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		if err := s.ndr.DeletePcapJob(ctx, q.ID); err != nil {
			return nil, err
		}
		return true, nil

	case "POST ndr/overview":
		var q struct {
			SourceID string `json:"sourceId"`
			Period   string `json:"period"`
			SinceNs  int64  `json:"sinceNs"`
			UntilNs  int64  `json:"untilNs"`
		}
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		since := ndrPeriodSinceNs(q.SourceID, q.Period, q.SinceNs)
		return s.ndr.Store().Query().GetOverview(ctx, q.SourceID, since, q.UntilNs)

	case "POST ndr/flows":
		var q model.FlowQuery
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		return s.ndr.Store().Query().ListFlows(ctx, q)

	case "POST ndr/flow-detail":
		var q struct {
			SourceID    string `json:"sourceId"`
			CommunityID string `json:"communityId"`
			Limit       int    `json:"limit"`
		}
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		flows, events, err := s.ndr.Store().Query().GetFlowTimeline(ctx, q.SourceID, q.CommunityID, q.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"flows": flows, "events": events}, nil

	case "POST ndr/alerts":
		var q model.AlertQuery
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		return s.ndr.Store().Query().ListAlerts(ctx, q)

	case "POST ndr/alert-dispose":
		var q struct {
			ID      string `json:"id"`
			Status  string `json:"status"`
			Ban     bool   `json:"ban"`
			Minutes int    `json:"minutes"`
			Reason  string `json:"reason"`
		}
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		alert, err := s.ndr.Store().Query().GetAlert(ctx, strings.TrimSpace(q.ID))
		if err != nil {
			return nil, err
		}
		var banID string
		status := strings.TrimSpace(q.Status)
		if q.Ban {
			mins := q.Minutes
			if mins == 0 {
				mins = 60
			}
			banID, err = s.ndrManualBan(ctx, alert, mins, q.Reason, u.Name)
			if err != nil {
				return nil, err
			}
			if status == "" {
				status = model.AlertMitigated
			}
		}
		if status == "" {
			status = model.AlertAcknowledged
		}
		nowNs := time.Now().UTC().UnixNano()
		if err := s.ndr.Store().Config().DisposeAlert(ctx, alert.ID, status, banID, u.Name, nowNs); err != nil {
			return nil, err
		}
		return s.ndr.Store().Query().GetAlert(ctx, alert.ID)

	case "POST ndr/topology":
		var q struct {
			SourceID    string `json:"sourceId"`
			AppProtocol string `json:"appProtocol"`
			AlertsOnly  bool   `json:"alertsOnly"`
			Search      string `json:"search"`
			Internal    *bool  `json:"internal"`
			Limit       int    `json:"limit"`
			Offset      int    `json:"offset"`
		}
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		graph, err := s.ndr.Store().Query().GetTopology(ctx, model.TopologyQuery{
			SourceID:    q.SourceID,
			AppProtocol: q.AppProtocol,
			AlertsOnly:  q.AlertsOnly,
		})
		if err != nil {
			return nil, err
		}
		assets, err := s.ndr.Store().Query().ListHostAssets(ctx, model.AssetQuery{
			SourceID: q.SourceID,
			Internal: q.Internal,
			Search:   q.Search,
			Limit:    q.Limit,
			Offset:   q.Offset,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"graph": graph, "assets": assets}, nil

	case "GET ndr/rulesets":
		return s.ndr.Store().Config().ListRulesets(ctx, u.Role == "admin")

	case "POST ndr/ruleset":
		var q ndr.RulesetEdit
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		return s.ndr.Rulesets().ApplyEdit(ctx, q, s.ndr.HomeNetExpr(), u.Name)

	case "POST ndr/ruleset-trial":
		select {
		case s.requests <- struct{}{}:
			defer func() { <-s.requests }()
		default:
			fail(w, 429, "本机规则校验繁忙，请稍后重试")
			return nil, errAlreadyResponded
		}
		var q ndr.RulesetTrialRequest
		if !decode(w, r, &q) {
			return nil, errAlreadyResponded
		}
		return s.ndr.Rulesets().RunTrial(ctx, q, s.ndr.HomeNetExpr())

	default:
		http.NotFound(w, r)
		return nil, errAlreadyResponded
	}
}

var errAlreadyResponded = errors.New("responded")

func (s *server) uploadNDRPcap(ctx context.Context, w http.ResponseWriter, r *http.Request, actor string) (any, error) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
		return nil, errors.New("请使用 multipart/form-data 上传抓包文件")
	}
	body := http.MaxBytesReader(w, r.Body, ndr.MaxPcapUploadBytes+(2<<20))
	mr := multipart.NewReader(body, params["boundary"])
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("读取上传文件失败，请检查文件大小上限（200 MiB）")
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		filename := part.FileName()
		job, impErr := s.ndr.ImportPcap(ctx, filename, part, actor)
		_ = part.Close()
		return job, impErr
	}
	return nil, errors.New("未收到有效的 file 上传字段")
}
