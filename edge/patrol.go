package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/firebreak/gateway"
)

type PatrolStatus struct {
	Enabled     bool      `json:"enabled"`
	Last        time.Time `json:"last"`
	Runs        int       `json:"runs"`
	Tokens      int64     `json:"tokens"`
	Summary     string    `json:"summary"`
	Unavailable bool      `json:"unavailable"`
}
type patrol struct {
	mu     sync.Mutex
	status PatrolStatus
}

func (p *patrol) snapshot() PatrolStatus { p.mu.Lock(); defer p.mu.Unlock(); return p.status }

// StartPatrol is opt-in. Only numerical counters go to a user-selected model.
// A model response is plain text and is never parsed as a command.
func (a *App) StartPatrol(ctx context.Context, endpoint, model, key string, interval time.Duration) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		!(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) || model == "" || interval < time.Minute {
		return errors.New("值守需要 HTTPS 或本机模型地址、模型名以及至少一分钟间隔")
	}
	p := &a.patrol
	p.mu.Lock()
	if p.status.Enabled {
		p.mu.Unlock()
		return errors.New("值守已运行")
	}
	p.status.Enabled = true
	p.mu.Unlock()
	go func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			summary, n, err := ask(ctx, endpoint, model, key, a.Status().Stats)
			p.mu.Lock()
			p.status.Last = time.Now().UTC()
			p.status.Unavailable = err != nil
			if err == nil {
				p.status.Summary = summary
				p.status.Runs++
				p.status.Tokens += n
			}
			p.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}

func ask(ctx context.Context, endpoint, model, key string, s gateway.Stats) (string, int64, error) {
	stats, _ := json.Marshal(s)
	b, _ := json.Marshal(map[string]any{"model": model, "max_tokens": 300, "messages": []map[string]string{{"role": "user", "content": fmt.Sprintf("按当前配置生效以来的累计计数，简述网站防护情况和一项建议。命中是事件数，不等于攻击请求数。缺少数据请直说。%s", stats)}}})
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(b))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	var result struct {
		Choices []struct{ Message struct{ Content string } }
		Usage   struct {
			Tokens int64 `json:"total_tokens"`
		}
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&result) != nil || len(result.Choices) == 0 || strings.TrimSpace(result.Choices[0].Message.Content) == "" {
		return "", 0, errors.New("模型服务暂不可用")
	}
	return result.Choices[0].Message.Content, result.Usage.Tokens, nil
}
