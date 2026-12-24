package community

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/firetpl"
	"github.com/yaklang/firebreak/gateway"
	"github.com/yaklang/firebreak/policy"
)

type customRule struct {
	ID       string `json:"id"`
	Revision int    `json:"revision"`
	Source   string `json:"source"`
	Enabled  bool   `json:"enabled"`
}
type ruleEdit struct {
	Action, ID, Source string
	Generation         int64
	Enabled            bool
}

func template(raw string) (policy.Version, error) {
	var v policy.Version
	if len(raw) == 0 || len(raw) > 48<<10 {
		return v, errors.New("请输入非空的 FireTpl YAML，最大 48 KiB")
	}
	t, err := firetpl.ParseYAML(raw)
	if err != nil {
		return v, err
	}
	if t.ID == "" || len(t.ID) > 96 || strings.HasPrefix(t.ID, "secvec-") {
		return v, errors.New("请输入独立的规则 ID，不可使用 SecVec 前缀")
	}
	sev := t.Meta.Severity
	if sev == "" {
		sev = "medium"
	}
	prio := t.Meta.Priority
	if prio == 0 {
		prio = 100
	}
	action := t.Mitigation.Action
	if action == "" || t.Mitigation.Mode == "observe" {
		action = "observe"
	}
	d := policy.Definition{Name: t.Meta.Name, Description: t.Meta.Description, Engine: "firetpl", Source: raw, Severity: sev, Priority: prio, Kind: "standard", TargetIDs: []string{"*"}, Action: action, Diagnostics: policy.Diagnostics{Level: "summary"}, Strategy: policy.Strategy{HitCount: 3, WindowSeconds: 60, BlockSeconds: 300, RatePerSecond: 10}}
	if issues := policy.Validate(d); len(issues) > 0 {
		return v, errors.New(strings.Join(issues, " · "))
	}
	return policy.Version{ID: t.ID, Revision: 1, Definition: d}, nil
}
func (s *server) restoreRules() error {
	var raw []byte
	err := s.db.QueryRow("SELECT version,data FROM local_rules WHERE id=1").Scan(&s.generation, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		s.generation = 1
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &s.rules); err != nil {
		return err
	}
	return s.install(s.rules, s.generation)
}
func (s *server) install(rules []customRule, version int64) error {
	full := make([]policy.Version, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			v, err := template(r.Source)
			if err != nil {
				return err
			}
			v.Revision = r.Revision
			full = append(full, v)
		}
	}
	_, err := s.Engine.Apply(engine.LocalPolicy(version, full))
	return err
}
func (s *server) catalog(admin bool) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []any{}
	for _, c := range s.rules {
		v, err := template(c.Source)
		if err != nil {
			continue
		}
		d := v.Definition
		if !admin {
			d.Source = ""
		}
		list = append(list, map[string]any{"name": d.Name, "description": d.Description, "id": v.ID, "revision": c.Revision, "enabled": c.Enabled, "custom": true, "severity": d.Severity, "action": d.Action, "source": d.Source})
	}
	return map[string]any{"generation": s.generation, "rules": list}
}
func (s *server) changeRule(q ruleEdit) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.Action != "validate" && s.generation != q.Generation {
		return nil, errors.New("检测策略已更新，请刷新后再修改")
	}
	next := slices.Clone(s.rules)
	idx := slices.IndexFunc(next, func(r customRule) bool { return r.ID == q.ID })
	switch q.Action {
	case "remove", "toggle":
		if idx < 0 {
			return nil, errors.New("仅允许修改自定义规则")
		}
		if q.Action == "remove" {
			next = slices.Delete(next, idx, idx+1)
		} else {
			next[idx].Enabled = q.Enabled
		}
	case "save", "validate":
		v, err := template(q.Source)
		if err != nil {
			return nil, err
		}
		if (q.ID != "" && (idx < 0 || v.ID != q.ID)) || q.ID == "" && slices.ContainsFunc(next, func(r customRule) bool { return r.ID == v.ID }) {
			return nil, errors.New("规则 ID 冲突或发生变化")
		}
		if q.Action == "validate" {
			return map[string]string{"name": v.Definition.Name, "action": v.Definition.Action}, nil
		}
		item := customRule{ID: v.ID, Source: q.Source, Enabled: q.Enabled, Revision: 1}
		if idx < 0 {
			if len(next) >= 64 {
				return nil, errors.New("最多保存 64 条本机规则")
			}
			next = append(next, item)
		} else {
			item.Revision = next[idx].Revision + 1
			next[idx] = item
		}
	default:
		return nil, errors.New("无效的规则操作")
	}
	data, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	version := s.generation + 1
	if _, err = tx.Exec("INSERT OR REPLACE INTO local_rules(id,version,data) VALUES(1,?,?)", version, data); err != nil {
		return nil, err
	}
	if err = s.install(next, version); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		s.generation = version + 1
		return nil, errors.Join(err, s.install(s.rules, s.generation))
	}
	s.generation = version
	s.rules = next
	return true, nil
}

type fixture struct{ Format, Input string }

func parseFixture(q fixture) (policy.Sample, error) {
	if strings.TrimSpace(q.Input) == "" || len(q.Input) > policy.SecVecMaxPacket {
		return policy.Sample{}, errors.New("请输入有效的文本或 HTTP 请求，最多 128 KiB")
	}
	raw := q.Input
	switch q.Format {
	case "text":
		raw = fmt.Sprintf("POST /inspect HTTP/1.1\r\nHost: local.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(q.Input), q.Input)
	case "http":
		// Normalize only the header section pasted from an editor.
		head, body, found := strings.Cut(raw, "\r\n\r\n")
		if !found {
			head, body, _ = strings.Cut(raw, "\n\n")
		}
		head = strings.ReplaceAll(strings.ReplaceAll(strings.TrimRight(head, "\r\n"), "\r\n", "\n"), "\n", "\r\n")
		lower := strings.ToLower(head)
		if len(body) > 0 && !strings.Contains(lower, "\ncontent-length:") && !strings.Contains(lower, "\ntransfer-encoding:") {
			head += fmt.Sprintf("\r\nContent-Length: %d", len(body))
		}
		raw = head + "\r\n\r\n" + body
	default:
		return policy.Sample{}, errors.New("未知测试格式")
	}
	if len(raw) > policy.SecVecMaxPacket {
		return policy.Sample{}, errors.New("封装后超过 128 KiB，请缩短内容")
	}
	sample, err := policy.ParseRawHTTPPacket([]byte(raw))
	if err != nil {
		return policy.Sample{}, err
	}
	sample.RawRequest = raw
	return sample, nil
}

// Test feeds synthetic requests to a detached copy of the live policy. It never
// dials the Host, executes the response, writes a review or increments live stats.
func (s *server) test(ctx context.Context, q fixture) (any, error) {
	started := time.Now()
	sample, err := parseFixture(q)
	if err != nil {
		return nil, err
	}
	raw := sample.RawRequest
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var obs *policy.SecVecHTTP
	if policy.SecVecHTTPEnabled {
		obs, _, err = policy.InspectSecVecHTTP([]byte(raw), policy.CaptureComplete, true)
		if err != nil {
			return nil, err
		}
	}
	_, matches, err := s.Engine.Exercise(ctx, sample, 1, true)
	if err != nil {
		return nil, err
	}
	hits := []any{}
	for _, m := range matches {
		hits = append(hits, gateway.MatchEvent(m, true))
	}
	return map[string]any{"observation": obs, "matches": hits, "bytes": len(raw), "micros": time.Since(started).Microseconds(), "method": sample.Method}, nil
}

type ruleTrial struct{ ID, Source, Input string }

func (s *server) trialVersion(q ruleTrial) (policy.Version, error) {
	if q.Source != "" {
		v, err := template(q.Source)
		if err == nil && q.ID != "" && q.ID != v.ID {
			return v, errors.New("编辑时不能更改规则 ID")
		}
		return v, err
	}
	s.mu.Lock()
	i := slices.IndexFunc(s.rules, func(r customRule) bool { return r.ID == q.ID })
	var source string
	if i >= 0 {
		source = s.rules[i].Source
	}
	s.mu.Unlock()
	if source != "" {
		return template(source)
	}
	return policy.Version{}, errors.New("请选择现有规则或输入 YAML")
}

// Evaluate exactly one template, including a disabled rule or unsaved draft.
// This cannot increment frequency counters, publish a policy or dial the target.
func (s *server) tryRule(q ruleTrial) (any, error) {
	sample, err := parseFixture(fixture{"http", q.Input})
	if err != nil {
		return nil, err
	}
	v, err := s.trialVersion(q)
	if err != nil {
		return nil, err
	}
	ct, err := policy.CompileFireTpl(v.Definition, firetpl.ChannelConfig{})
	if err != nil {
		return nil, err
	}
	if ct.Mode == firetpl.ChannelResponseOnly || ct.Mode == firetpl.ChannelDisabled {
		return nil, errors.New("此规则没有请求阶段，单个 HTTP 请求无法验证响应条件")
	}
	in := policy.SampleToFireTplRequest(sample, nil)
	started := time.Now()
	res, err := ct.EvalRequest(in)
	elapsed := time.Since(started).Microseconds()
	if err != nil {
		return nil, err
	}
	var clauses []map[string]any
	for _, c := range res.Clauses[:min(16, len(res.Clauses))] {
		// Do not return rule source, raw matched values or extracted variables.
		clauses = append(clauses, map[string]any{"part": c.Part, "type": c.Type, "start": c.OffsetStart, "end": c.OffsetEnd})
	}
	return map[string]any{"id": v.ID, "matched": res.Matched, "clauses": clauses, "count": len(res.Clauses),
		"response": ct.Mode == firetpl.ChannelDual, "frequency": ct.Template.Frequency != nil && ct.Template.Frequency.Enabled,
		"transforms": res.TransformsApplied, "method": sample.Method, "bytes": len(sample.RawRequest), "micros": elapsed}, nil
}
