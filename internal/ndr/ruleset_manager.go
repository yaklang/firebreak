package ndr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/shark/pcaputil"
	"github.com/yaklang/shark/suricata"

	"github.com/yaklang/firebreak/internal/ndr/analyze"
	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/internal/ndr/store"
)

const MaxCustomRulesetBytes = 512 << 10 // 512 KiB per custom ruleset submission

type RulesetEdit struct {
	Action      string `json:"action"` // upsert | toggle | delete | reload
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Enabled     bool   `json:"enabled"`
	Content     string `json:"content,omitempty"`
}

type RulesetTrialRequest struct {
	Content   string `json:"content"`
	PcapJobID string `json:"pcapJobId,omitempty"`
}

type RulesetTrialResult struct {
	ValidRules   int                      `json:"validRules"`
	InvalidRules int                      `json:"invalidRules"`
	Diagnostics  []model.ValidationIssue  `json:"diagnostics"`
	Alerts       []model.DetectionAlert   `json:"alerts"`
	Packets      uint64                   `json:"packets"`
	DurationMs   int64                    `json:"durationMs"`
	TargetLabel  string                   `json:"targetLabel"`
}

type RulesetManager struct {
	store store.Store

	mu          sync.RWMutex
	compiled    *suricata.CompiledRuleset
	priorities  map[[2]int]int
	activeRules int
	reloads     uint64
	onReload    func(*suricata.CompiledRuleset) error
}

func newRulesetManager(st store.Store, onReload func(*suricata.CompiledRuleset) error) *RulesetManager {
	return &RulesetManager{
		store:      st,
		priorities: map[[2]int]int{},
		onReload:   onReload,
	}
}

func (rm *RulesetManager) seedBuiltins(ctx context.Context, homeNetExpr string) error {
	existing, err := rm.store.Config().ListRulesets(ctx, false)
	if err != nil {
		return err
	}
	byID := make(map[string]model.SuricataRuleset, len(existing))
	for _, rs := range existing {
		byID[rs.ID] = rs
	}

	suriCfg := suricata.Config{
		HomeNet:                homeNetExpr,
		ExternalNet:            "!$HOME_NET",
		PreserveProtocolParser: true,
	}
	now := time.Now().UTC().UnixNano()

	for _, spec := range builtinRulesetSpecs {
		rawBytes, err := builtinRulesFS.ReadFile(spec.File)
		if err != nil {
			return fmt.Errorf("read embedded ruleset %s: %w", spec.File, err)
		}
		raw := string(rawBytes)
		sum := sha256.Sum256(rawBytes)
		hash := hex.EncodeToString(sum[:])

		enabled := true
		createdNs := now
		if prev, ok := byID[spec.ID]; ok {
			enabled = prev.Enabled
			createdNs = prev.CreatedAtNs
			if prev.SHA256 == hash && prev.ValidRules > 0 {
				continue
			}
		}

		metas, issues, err := suricata.ValidateRules(raw, suriCfg)
		if err != nil {
			return fmt.Errorf("validate embedded ruleset %s: %w", spec.ID, err)
		}
		diags := convertIssues(issues)
		if err := rm.store.Config().UpsertRuleset(ctx, model.SuricataRuleset{
			ID:            spec.ID,
			Name:          spec.Name,
			Description:   spec.Description,
			Kind:          model.RulesetBuiltin,
			Enabled:       enabled,
			PriorityOrder: spec.Priority,
			TotalRules:    len(metas) + len(diags),
			ValidRules:    len(metas),
			InvalidRules:  len(diags),
			Diagnostics:   diags,
			SHA256:        hash,
			Content:       raw,
			UpdatedBy:     "system",
			CreatedAtNs:   createdNs,
			UpdatedAtNs:   now,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (rm *RulesetManager) CompileAndReload(ctx context.Context, homeNetExpr string) error {
	rulesets, err := rm.store.Config().ListRulesets(ctx, true)
	if err != nil {
		return err
	}
	var combined strings.Builder
	for _, rs := range rulesets {
		if !rs.Enabled || strings.TrimSpace(rs.Content) == "" {
			continue
		}
		combined.WriteString("# ruleset: ")
		combined.WriteString(rs.ID)
		combined.WriteByte('\n')
		combined.WriteString(rs.Content)
		combined.WriteByte('\n')
	}

	suriCfg := suricata.Config{
		HomeNet:                homeNetExpr,
		ExternalNet:            "!$HOME_NET",
		PreserveProtocolParser: true,
	}
	next, _, err := suricata.CompileRuleset(combined.String(), suriCfg)
	if err != nil {
		return err
	}

	metas := next.Rules()
	prio := make(map[[2]int]int, len(metas))
	for _, m := range metas {
		gid := m.GID
		if gid <= 0 {
			gid = 1
		}
		prio[[2]int{gid, m.SID}] = m.Priority
	}

	if rm.onReload != nil {
		if err := rm.onReload(next); err != nil {
			_ = next.Close()
			return err
		}
	}

	rm.mu.Lock()
	old := rm.compiled
	rm.compiled = next
	rm.priorities = prio
	rm.activeRules = len(metas)
	rm.reloads++
	rm.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	return nil
}

// NewIsolatedEngine creates a dedicated suricata.Engine bound to the currently
// active CompiledRuleset (safe for concurrent offline PCAP replay jobs).
func (rm *RulesetManager) NewIsolatedEngine(opts ...suricata.EngineOption) (*suricata.Engine, error) {
	rm.mu.RLock()
	current := rm.compiled
	rm.mu.RUnlock()
	baseOpts := []suricata.EngineOption{suricata.WithPreserveProtocolParser(true)}
	baseOpts = append(baseOpts, opts...)
	return suricata.NewEngine(current, baseOpts...)
}

func (rm *RulesetManager) PriorityFor(gid, sid int) int {
	if gid <= 0 {
		gid = 1
	}
	rm.mu.RLock()
	p := rm.priorities[[2]int{gid, sid}]
	rm.mu.RUnlock()
	return p
}

func (rm *RulesetManager) ActiveStats() (activeRules int, reloads uint64) {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.activeRules, rm.reloads
}

func (rm *RulesetManager) Close() error {
	rm.mu.Lock()
	old := rm.compiled
	rm.compiled = nil
	rm.activeRules = 0
	rm.mu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

func (rm *RulesetManager) ApplyEdit(ctx context.Context, edit RulesetEdit, homeNetExpr, actor string) (any, error) {
	now := time.Now().UTC().UnixNano()
	switch edit.Action {
	case "reload":
		if err := rm.CompileAndReload(ctx, homeNetExpr); err != nil {
			return nil, err
		}
		rules, reloads := rm.ActiveStats()
		return map[string]any{"activeRules": rules, "reloads": reloads}, nil

	case "toggle":
		if strings.TrimSpace(edit.ID) == "" {
			return nil, errors.New("缺少规则集标识")
		}
		if err := rm.store.Config().SetRulesetEnabled(ctx, edit.ID, edit.Enabled, actor, now); err != nil {
			return nil, err
		}
		if err := rm.CompileAndReload(ctx, homeNetExpr); err != nil {
			return nil, err
		}
		return rm.store.Config().GetRuleset(ctx, edit.ID)

	case "delete":
		id := strings.TrimSpace(edit.ID)
		if id == "" || strings.HasPrefix(id, "builtin-") {
			return nil, errors.New("内置规则集不可删除，可将其停用")
		}
		if err := rm.store.Config().DeleteRuleset(ctx, id); err != nil {
			return nil, err
		}
		if err := rm.CompileAndReload(ctx, homeNetExpr); err != nil {
			return nil, err
		}
		return true, nil

	case "upsert":
		name := strings.TrimSpace(edit.Name)
		if name == "" || len(name) > 128 {
			return nil, errors.New("请填写 1 至 128 字符的规则集名称")
		}
		content := strings.TrimSpace(edit.Content)
		if content == "" || len(content) > MaxCustomRulesetBytes {
			return nil, errors.New("规则集内容不能为空且不能超过 512 KiB")
		}
		id := strings.TrimSpace(edit.ID)
		if strings.HasPrefix(id, "builtin-") {
			return nil, errors.New("内置规则集只允许启用或停用，如需扩展请新建自定义规则集")
		}
		createdNs := now
		if id == "" {
			id = "custom-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		} else if prev, err := rm.store.Config().GetRuleset(ctx, id); err == nil {
			createdNs = prev.CreatedAtNs
		}

		suriCfg := suricata.Config{
			HomeNet:                homeNetExpr,
			ExternalNet:            "!$HOME_NET",
			PreserveProtocolParser: true,
		}
		metas, issues, err := suricata.ValidateRules(content, suriCfg)
		if err != nil {
			return nil, err
		}
		if len(metas) == 0 {
			msg := "未解析出任何可执行的有效 Suricata alert 规则"
			if len(issues) > 0 {
				msg = fmt.Sprintf("第 %d 行规则校验未通过: %s", issues[0].Line, issues[0].Message)
			}
			return nil, errors.New(msg)
		}
		diags := convertIssues(issues)
		sum := sha256.Sum256([]byte(content))
		kind := model.RulesetCustom
		if edit.Kind == model.RulesetImported {
			kind = model.RulesetImported
		}
		rs := model.SuricataRuleset{
			ID:            id,
			Name:          name,
			Description:   strings.TrimSpace(edit.Description),
			Kind:          kind,
			Enabled:       edit.Enabled,
			PriorityOrder: 100,
			TotalRules:    len(metas) + len(diags),
			ValidRules:    len(metas),
			InvalidRules:  len(diags),
			Diagnostics:   diags,
			SHA256:        hex.EncodeToString(sum[:]),
			Content:       content,
			UpdatedBy:     actor,
			CreatedAtNs:   createdNs,
			UpdatedAtNs:   now,
		}
		if err := rm.store.Config().UpsertRuleset(ctx, rs); err != nil {
			return nil, err
		}
		if err := rm.CompileAndReload(ctx, homeNetExpr); err != nil {
			return nil, err
		}
		return rs, nil

	default:
		return nil, errors.New("不支持的规则集操作")
	}
}

// RunTrial validates candidate Suricata rules and executes them in an isolated
// temporary Engine against either an uploaded PCAP job or a built-in synthetic trace.
func (rm *RulesetManager) RunTrial(ctx context.Context, req RulesetTrialRequest, homeNetExpr string) (RulesetTrialResult, error) {
	raw := strings.TrimSpace(req.Content)
	if raw == "" || len(raw) > MaxCustomRulesetBytes {
		return RulesetTrialResult{}, errors.New("请输入待验证的 Suricata 规则文本（上限 512 KiB）")
	}
	start := time.Now()
	suriCfg := suricata.Config{
		HomeNet:                homeNetExpr,
		ExternalNet:            "!$HOME_NET",
		PreserveProtocolParser: false,
	}
	compiled, issues, err := suricata.CompileRuleset(raw, suriCfg)
	diags := convertIssues(issues)
	if err != nil {
		return RulesetTrialResult{
			InvalidRules: len(diags),
			Diagnostics:  diags,
			Alerts:       []model.DetectionAlert{},
		}, err
	}
	defer compiled.Close()

	metas := compiled.Rules()
	if len(metas) == 0 {
		return RulesetTrialResult{
			ValidRules:   0,
			InvalidRules: len(diags),
			Diagnostics:  diags,
			Alerts:       []model.DetectionAlert{},
			DurationMs:   time.Since(start).Milliseconds(),
		}, nil
	}

	prio := make(map[[2]int]int, len(metas))
	for _, m := range metas {
		gid := m.GID
		if gid <= 0 {
			gid = 1
		}
		prio[[2]int{gid, m.SID}] = m.Priority
	}

	var matched []model.DetectionAlert
	var mu sync.Mutex
	eng, err := suricata.NewEngine(compiled, suricata.WithOnAlert(func(a *suricata.Alert) {
		if a == nil {
			return
		}
		gid := a.GID
		if gid <= 0 {
			gid = 1
		}
		sig := analyze.SignalFromSuricata("trial", a, prio[[2]int{gid, a.SID}])
		alert := analyze.SignalToAlert(sig)
		mu.Lock()
		if len(matched) < 100 {
			matched = append(matched, alert)
		}
		mu.Unlock()
	}))
	if err != nil {
		return RulesetTrialResult{}, err
	}
	defer eng.Close()

	targetLabel := "内置合成验证流量 (DNS + HTTP)"
	opts := []pcaputil.CaptureOption{
		pcaputil.WithContext(ctx),
		eng.CaptureOption(),
	}
	if jobID := strings.TrimSpace(req.PcapJobID); jobID != "" {
		job, err := rm.store.Config().GetPcapJob(ctx, jobID)
		if err != nil {
			return RulesetTrialResult{}, errors.New("未找到指定的离线抓包任务")
		}
		if _, statErr := os.Stat(job.StoragePath); statErr != nil {
			return RulesetTrialResult{}, errors.New("该离线抓包原始文件已被清理，请选择其他样本")
		}
		targetLabel = job.Filename
		if err := pcaputil.OpenPcapFile(job.StoragePath, opts...); err != nil {
			return RulesetTrialResult{}, err
		}
	} else {
		sample, err := BuildSyntheticTrialPcap()
		if err != nil {
			return RulesetTrialResult{}, err
		}
		if err := pcaputil.ReplayPcap(bytes.NewReader(sample), opts...); err != nil {
			return RulesetTrialResult{}, err
		}
	}

	stats := eng.Stats()
	if matched == nil {
		matched = []model.DetectionAlert{}
	}
	return RulesetTrialResult{
		ValidRules:   len(metas),
		InvalidRules: len(diags),
		Diagnostics:  diags,
		Alerts:       matched,
		Packets:      stats.PhysicalPackets,
		DurationMs:   time.Since(start).Milliseconds(),
		TargetLabel:  targetLabel,
	}, nil
}

func convertIssues(issues []suricata.ValidationIssue) []model.ValidationIssue {
	if len(issues) == 0 {
		return []model.ValidationIssue{}
	}
	out := make([]model.ValidationIssue, 0, len(issues))
	for _, iss := range issues {
		out = append(out, model.ValidationIssue{
			Severity: iss.Severity,
			Stage:    iss.Stage,
			Line:     iss.Line,
			SID:      iss.SID,
			GID:      iss.GID,
			Keyword:  iss.Keyword,
			Message:  iss.Message,
			Raw:      iss.Raw,
		})
	}
	return out
}
