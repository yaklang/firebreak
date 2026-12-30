package community

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/yaklang/firebreak/internal/aihub"
	"github.com/yaklang/firebreak/internal/uilang"
)

const localProfile = "local-edge"

type aiSettings struct {
	BaseURL     string `json:"baseUrl"`
	Model       string `json:"model"`
	Key         string `json:"key,omitempty"`
	HasKey      bool   `json:"hasKey,omitempty"`
	ClearKey    bool   `json:"clearKey,omitempty"`
	Remove      bool   `json:"remove,omitempty"`
	Minutes     int    `json:"minutes"`
	NativeTools bool   `json:"nativeTools"`
}

func (s *server) settings(ctx context.Context) (aiSettings, error) {
	var a aiSettings
	cfg, err := s.ai.Config(ctx)
	if err != nil {
		return a, err
	}
	if len(cfg.Models) > 0 {
		p := cfg.Models[0]
		a.BaseURL, a.Model, a.HasKey, a.NativeTools = p.BaseURL, p.Model, p.KeyConfigured, p.EnableNativeTools
	}
	err = s.db.QueryRowContext(ctx, "SELECT minutes FROM schedule WHERE id=1").Scan(&a.Minutes)
	return a, err
}

func (s *server) setModel(ctx context.Context, a aiSettings) error {
	s.models.Lock()
	defer s.models.Unlock()
	a.Key = strings.TrimSpace(a.Key)
	a.BaseURL = strings.TrimRight(strings.TrimSpace(a.BaseURL), "/")
	a.Model = strings.TrimSpace(a.Model)
	if a.Remove {
		a.Minutes = 0
	}
	switch a.Minutes {
	case 0, 5, 15, 30, 60, 360, 1440:
	default:
		return errors.New("不支持该巡检频率")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if a.Remove {
		_, err = tx.ExecContext(ctx, "DELETE FROM ai_model_profiles WHERE id=?", localProfile)
	} else {
		u, e := url.Parse(a.BaseURL)
		if e != nil || u.Hostname() == "" || !(u.Scheme == "https" || u.Scheme == "http" && (net.ParseIP(u.Hostname()).IsLoopback() || u.Hostname() == "localhost")) {
			return errors.New("请使用 HTTPS 网关或本机 HTTP 地址")
		}
		m := aihub.ModelFields{Name: "社区版值守", Provider: "custom", Model: a.Model, BaseURL: a.BaseURL, APIType: "chat_completions", Tier: "intelligent", MaxTokens: 2048, TimeoutMs: 45000, Enabled: true, EnableNativeTools: a.NativeTools}
		raw, sealed, e := s.ai.EncodeLocalProfile(localProfile, m, a.Key)
		if e != nil {
			return e
		}
		if a.Key == "" && !a.ClearKey {
			var prior []byte
			e = tx.QueryRowContext(ctx, "SELECT profile,sealed_key FROM ai_model_profiles WHERE id=?", localProfile).Scan(&prior, &sealed)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if len(sealed) > 0 {
				var old aihub.ModelFields
				if json.Unmarshal(prior, &old) != nil || old.BaseURL != m.BaseURL {
					return errors.New("更换网关需要重新填写或清除密钥")
				}
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO ai_model_profiles(id,profile,priority,sealed_key) VALUES(?,?,1,?)", localProfile, raw, sealed)
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE schedule SET minutes=? WHERE id=1", a.Minutes); err != nil {
		return err
	}
	if err = tx.Commit(); err == nil {
		select {
		case s.reschedule <- struct{}{}:
		default:
		}
	}
	return err
}

type report struct {
	ID      int64  `json:"id"`
	Created int64  `json:"created"`
	Text    string `json:"text"`
	Model   string `json:"model"`
	Tokens  int    `json:"tokens"`
	OK      bool   `json:"ok"`
}

func (s *server) reports() ([]report, error) {
	rows, err := s.db.Query("SELECT id,created,report,model,tokens,ok FROM patrol ORDER BY id DESC LIMIT 50")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []report{}
	for rows.Next() {
		var r report
		if err = rows.Scan(&r.ID, &r.Created, &r.Text, &r.Model, &r.Tokens, &r.OK); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Only coarse counters can leave the machine automatically. Never put raw event
// fields, site names, rule text or capture bodies into a model prompt.
func (s *server) summary(ctx context.Context, lang uilang.Language) (string, error) {
	st := s.App.Status()
	st.Queue += len(s.decoys.events)
	st.Dropped += s.decoys.dropped.Load()
	mode := st.Policy.Mode
	if mode == "" {
		mode = lang.Text("未接入", "not connected")
	}
	enforce := st.Policy.Enforce
	if p := s.plan(ctx); p != nil {
		mode = "nginx/" + p.State
		enforce = p.State == "active" && p.ProtectionMode == "enforce"
		st.Stats.Requests = p.Requests
	}
	resp := s.Engine.Report()
	events, err := s.recent()
	if err != nil {
		return "", err
	}
	var high, detected, trap, semantic int
	for _, ev := range events {
		switch ev.Kind {
		case "honeypot":
			trap++
		case "detection":
			detected++
			if ev.Result.Semantic != nil {
				semantic++
			}
			if ev.Result.Evidence.Severity == "high" || ev.Result.Evidence.Severity == "critical" {
				high++
			}
		}
	}
	base := fmt.Sprintf(lang.Text(
		"当前接入=%s，启用 WAF 拦截=%t，当前网关累计请求=%d，本进程已加载自定义规则=%d、阻断=%d、拟阻断=%d、落盘队列=%d、丢弃=%d。最近 %d 条本机历史事件中检测命中 %d 条，其中高危及以上 %d 条、语义线索 %d 条，另有蜜罐访问 %d 条。历史可跨接入配置，事件数不等于请求数。",
		"Connection=%s, WAF enforcement=%t, gateway requests=%d, custom rules loaded=%d, blocked=%d, would block=%d, queued=%d, dropped=%d. The latest %d local events include %d detections (%d high or critical, %d semantic) and %d honeypot visits. History can span configurations. Event counts are not request counts.",
	), mode, enforce, st.Stats.Requests, len(resp.Rules), resp.Blocked, resp.WouldBlock, st.Queue, st.Dropped, len(events), detected, high, semantic, trap)
	if s.ndr != nil {
		base += s.ndr.PatrolSummary(ctx, lang == uilang.English)
	}
	return base, nil
}

func (s *server) answer(ctx context.Context, messages []aihub.Message, lang uilang.Language) (report, error) {
	if len(messages) == 0 || len(messages) > 12 || messages[len(messages)-1].Role != "user" {
		return report{}, errors.New("需要一个问题，最多保留六轮对话")
	}
	for i, m := range messages {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		if m.Role != role || len(m.Content) > 16384 || strings.TrimSpace(m.Content) == "" {
			return report{}, errors.New("无效对话或单条消息超过 16 KiB")
		}
	}
	select {
	case s.chat <- struct{}{}:
		defer func() { <-s.chat }()
	default:
		return report{}, errors.New("本机助手正在处理另一个任务")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	facts, err := s.summary(ctx, lang)
	if err != nil {
		return report{}, err
	}
	msgs := []aihub.Message{{Role: "system", Content: lang.Text(
		"你是 FireBreak 社区版的单站只读巡检助手。只依据本机统计和用户提供的内容回答。严禁声称已执行配置操作。WAF 拦截模式下，SecVec 会拦截达到门槛的高可信攻击。仅观察模式记录拟拦截。自定义 FireTpl 规则按启用状态和动作执行。以事件实际动作为准。用简洁中文说明证据、局限和可操作的建议。当前本机概况：",
		"You are the read-only assistant for a single FireBreak Community Edition site. Use only local summary statistics and user-provided information. Never claim to have made configuration changes. In WAF enforcement mode, SecVec blocks high-confidence attacks that reach the threshold. Observe mode records what would be blocked. Custom FireTpl rules follow their enabled state and action. Use the actual event action as evidence. Respond in concise English with evidence, limitations and practical recommendations. Local summary: ",
	) + facts}}
	// Same Yaklang ReAct loop as the console. No Core tools, remote operations or arbitrary actions.
	result, err := s.ai.Assist(ctx, "intelligent", append(msgs, messages...), nil)
	if err != nil || strings.TrimSpace(result.Text) == "" {
		return report{}, errors.New("模型未返回有效回答，请检查网关、模型、密钥与调用协议")
	}
	return report{Created: time.Now().Unix(), OK: true, Text: result.Text, Tokens: result.Tokens, Model: result.Model}, nil
}

func (s *server) inspect(ctx context.Context, lang uilang.Language) (report, error) {
	select {
	case s.jobs <- struct{}{}:
		defer func() { <-s.jobs }()
	default:
		return report{}, errors.New("本机巡检正在进行")
	}
	cfg, err := s.settings(ctx)
	if err != nil {
		return report{}, err
	}
	if cfg.Model == "" {
		return report{}, errors.New("请先配置 AI 模型")
	}
	r, err := s.answer(ctx, []aihub.Message{{Role: "user", Content: lang.Text(
		"检查接入状态、检测覆盖、诱捕活动和存储压力，先给结论，再列出最值得核对的证据与下一步。没有样本时不要推断安全。",
		"Review connectivity, detection coverage, honeypot activity and storage pressure. Lead with your conclusion, then list the most useful evidence to verify and next steps. Do not infer safety from missing samples.",
	)}}, lang)
	if err != nil {
		r = report{Created: time.Now().Unix(), Model: cfg.Model, Text: err.Error()}
	}
	inserted, e := s.db.Exec("INSERT INTO patrol(created,report,model,tokens,ok) VALUES(?,?,?,?,?)", r.Created, r.Text, r.Model, r.Tokens, r.OK)
	if e != nil {
		return report{}, e
	}
	r.ID, _ = inserted.LastInsertId()
	_, e = s.db.Exec("DELETE FROM patrol WHERE id<=?", r.ID-500)
	return r, e
}
func (s *server) ticker(ctx context.Context) {
	for {
		var minutes int
		if err := s.db.QueryRowContext(ctx, "SELECT minutes FROM schedule WHERE id=1").Scan(&minutes); err != nil {
			minutes = 0
		}
		var tick <-chan time.Time
		var timer *time.Timer
		if minutes > 0 {
			timer = time.NewTimer(time.Duration(minutes) * time.Minute)
			tick = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.reschedule:
			if timer != nil {
				timer.Stop()
			}
		case <-tick:
			_, _ = s.inspect(ctx, uilang.Process())
		}
	}
}
