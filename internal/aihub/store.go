package aihub

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Store struct {
	DB             *sql.DB
	KeyDir         string
	ModelTransport http.RoundTripper
}

type Policy struct {
	RoutingPolicy         string `json:"routingPolicy"`
	DisableFallback       bool   `json:"disableFallback"`
	EnableBuiltinFallback bool   `json:"enableBuiltinFallback"`
}
type Config struct {
	Policy
	Models    []Profile `json:"models"`
	UpdatedAt time.Time `json:"updatedAt"`
}
type ModelFields struct {
	Name              string  `json:"name"`
	Provider          string  `json:"provider"`
	Tier              string  `json:"tier"`
	Model             string  `json:"model"`
	BaseURL           string  `json:"baseUrl"`
	APIType           string  `json:"apiType"`
	Proxy             string  `json:"proxy,omitempty"`
	ThinkingLevel     string  `json:"thinkingLevel"`
	UseTemperature    bool    `json:"useTemperature,omitempty"`
	Temperature       float64 `json:"temperature"`
	MaxTokens         int     `json:"maxTokens"`
	TimeoutMs         int     `json:"timeoutMs"`
	EnableNativeTools bool    `json:"enableNativeTools"`
	Enabled           bool    `json:"enabled"`
}
type ModelInput struct {
	ModelFields
	APIKeyInput string `json:"apiKeyInput,omitempty"`
	ClearAPIKey bool   `json:"clearApiKey,omitempty"`
}
type Profile struct {
	ModelFields
	ID            string `json:"id"`
	Priority      int    `json:"priority"`
	KeyConfigured bool   `json:"apiKeyConfigured"`
	KeyHint       string `json:"apiKeyHint"`
	lastChanged   time.Time
	LastTest      *TestResult `json:"lastTest,omitempty"`
}
type TestResult struct {
	OK        bool      `json:"ok"`
	LatencyMs int64     `json:"latencyMs"`
	TestedAt  time.Time `json:"testedAt"`
	Message   string    `json:"message"`
}

var ErrInvalid = errors.New("设置无效")
var ErrConflict = errors.New("配置已更改，请刷新后重试")

func invalid(msg string) error { return fmt.Errorf("%w：%s", ErrInvalid, msg) }
func validURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil && u.Fragment == "" && u.RawQuery == "" && len(raw) <= 1024
}
func (m ModelFields) validate() error {
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 160 || strings.TrimSpace(m.Model) == "" || len(m.Model) > 200 {
		return invalid("请填写模型名称与型号")
	}
	if !slices.Contains([]string{"openai", "aibalance", "deepseek", "tongyi", "volcengine", "chatglm", "moonshot", "siliconflow", "openrouter", "gemini", "ollama", "custom"}, m.Provider) ||
		!slices.Contains([]string{"intelligent", "lightweight", "vision"}, m.Tier) ||
		!slices.Contains([]string{"chat_completions", "responses"}, m.APIType) ||
		!slices.Contains([]string{"", "none", "low", "medium", "high", "xhigh"}, m.ThinkingLevel) {
		return invalid("模型提供商、档位或协议无效")
	}
	if !validURL(m.BaseURL) || (m.Proxy != "" && !validURL(m.Proxy)) {
		return invalid("网关与代理须使用有效的 HTTP(S) 地址")
	}
	if m.Temperature < 0 || m.Temperature > 2 || m.MaxTokens < 1 || m.MaxTokens > 131072 || m.TimeoutMs < 1000 || m.TimeoutMs > 120000 {
		return invalid("参数超出模型范围")
	}
	return nil
}

// Publish a complete key atomically. Concurrent console starts can only ever read the winning key.
func (s Store) aead(create bool) (cipher.AEAD, error) {
	if s.KeyDir == "" {
		return nil, errors.New("模型凭据存储目录未配置")
	}
	path := filepath.Join(s.KeyDir, "ai-models.key")
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		tmp, e := os.CreateTemp(s.KeyDir, ".ai-key-")
		if e != nil {
			return nil, e
		}
		defer os.Remove(tmp.Name())
		buf := make([]byte, 32)
		if _, e = rand.Read(buf); e == nil {
			_, e = tmp.Write(buf)
		}
		if e == nil {
			e = tmp.Sync()
		}
		closeErr := tmp.Close()
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if e = os.Link(tmp.Name(), path); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
		key, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("模型凭据密钥长度错误")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readConfig(ctx context.Context, q queryer) (Config, error) {
	c := Config{Models: []Profile{}}
	err := q.QueryRowContext(ctx, "SELECT policy,disable_fallback,builtin_fallback,updated_at FROM ai_routing_settings WHERE id=1").Scan(&c.RoutingPolicy, &c.DisableFallback, &c.EnableBuiltinFallback, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	rows, err := q.QueryContext(ctx, "SELECT id,profile,priority,sealed_key IS NOT NULL,last_test,updated_at FROM ai_model_profiles ORDER BY priority,id")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var p Profile
		var raw, test []byte
		if err = rows.Scan(&p.ID, &raw, &p.Priority, &p.KeyConfigured, &test, &p.lastChanged); err != nil {
			return c, err
		}
		if err = json.Unmarshal(raw, &p.ModelFields); err != nil {
			return c, err
		}
		if p.KeyConfigured {
			p.KeyHint = "••••"
		}
		if len(test) > 0 {
			if err = json.Unmarshal(test, &p.LastTest); err != nil {
				return c, err
			}
		}
		c.Models = append(c.Models, p)
	}
	return c, rows.Err()
}
func (s Store) Config(ctx context.Context) (Config, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Config{}, err
	}
	defer tx.Rollback()
	c, err := readConfig(ctx, tx)
	if err != nil {
		return c, err
	}
	return c, tx.Commit()
}

type Step struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// EncodeLocalProfile prepares one embedded profile using the same validation
// and key format as Store. The local console owns its SQLite transaction.
func (s Store) EncodeLocalProfile(id string, m ModelFields, key string) (profile, sealed []byte, err error) {
	if err = m.validate(); err != nil {
		return
	}
	if len(key) > 8192 {
		return nil, nil, invalid("凭据过长")
	}
	if key != "" {
		sealed, err = s.sealCredential(id, key)
		if err != nil {
			return
		}
	}
	profile, err = json.Marshal(m)
	return
}
