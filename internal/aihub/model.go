package aihub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/yaklang/yaklang/common/ai/aid/aicommon/aiconfig"
	"github.com/yaklang/yaklang/common/ai/aispec"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Image   string `json:"-"`
}
type Result struct {
	Text   string
	Model  string
	Tokens int
	calls  []*aispec.ToolCall
	reason string
}

var ErrBuiltin = errors.New("使用内置引擎")

type gatewayStatus int

func (s gatewayStatus) Error() string { return fmt.Sprintf("模型网关返回 HTTP %d", int(s)) }

func imageGatewayError(err error) error {
	var status gatewayStatus
	if errors.As(err, &status) && (status == 400 || status == 415 || status == 422) {
		return fmt.Errorf("当前模型未接受图片输入（HTTP %d），请确认该模型支持识图", int(status))
	}
	return err
}

const maxAnswer = 64 << 10

// Route only through explicitly configured profiles. Yak's policy selection is pure;
// the global Yak process configuration belongs to other embeddings.
func PromptTier(prompt string) string {
	if aiconfig.IsComplexTask(prompt) {
		return "intelligent"
	}
	return "lightweight"
}

// SelectCandidatesForLoop resolves ordered active model profiles for embedded ReAct loops.
func SelectCandidatesForLoop(cfg Config, tier string) []Profile {
	return cfg.candidates(tier, "")
}

// Only the explicitly configured local model may receive a request.
func (c Config) candidates(tier string, _ string) []Profile {
	for _, profile := range c.Models {
		if profile.Enabled && profile.ID == "local-edge" && profile.Tier == tier {
			return []Profile{profile}
		}
	}
	return nil
}

type wireEvent struct {
	Type       string `json:"type"`
	Delta      string `json:"delta"`
	OutputText string `json:"output_text"`
	Output     []struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Choices []struct {
		Message Message `json:"message"`
		Delta   struct {
			Message
			Reason string             `json:"reasoning_content"`
			Calls  []*aispec.ToolCall `json:"tool_calls"`
		} `json:"delta"`
		Finish string `json:"finish_reason"`
	} `json:"choices"`
	Usage    providerUsage `json:"usage"`
	Response struct {
		Usage providerUsage `json:"usage"`
	} `json:"response"`
	Error json.RawMessage `json:"error"`
}

func draftOutput(raw []byte) (string, bool) {
	type fn struct {
		Name      string
		Arguments string
	}
	var response struct {
		Choices []struct {
			Message struct {
				ToolCalls []struct{ Function fn } `json:"tool_calls"`
			}
		}
		Output []struct {
			Type      string
			Name      string
			Arguments string
		}
	}
	if json.Unmarshal(raw, &response) != nil {
		return "", false
	}
	var values []fn
	for _, c := range response.Choices {
		for _, v := range c.Message.ToolCalls {
			values = append(values, v.Function)
		}
	}
	for _, v := range response.Output {
		if v.Type == "function_call" {
			values = append(values, fn{v.Name, v.Arguments})
		}
	}
	if len(values) != 1 || values[0].Name != "submit_draft" {
		return "", false
	}
	var args struct{ Content string }
	if json.Unmarshal([]byte(values[0].Arguments), &args) != nil || args.Content == "" {
		return "", false
	}
	return args.Content, true
}
func (s Store) credential(ctx context.Context, p Profile) (string, error) {
	if s.DB == nil {
		if !p.KeyConfigured {
			return "", nil
		}
		return "", errors.New("模型凭据存储不可用")
	}
	var err error
	var sealed []byte
	var currentRaw []byte
	if err = s.DB.QueryRowContext(ctx, "SELECT sealed_key,profile FROM ai_model_profiles WHERE id=$1", p.ID).Scan(&sealed, &currentRaw); err != nil {
		return "", err
	}
	var current ModelFields
	if err = json.Unmarshal(currentRaw, &current); err != nil {
		return "", err
	}
	if current != p.ModelFields {
		return "", ErrConflict
	}
	if len(sealed) > 0 {
		a, e := s.aead(false)
		if e != nil {
			return "", e
		}
		if len(sealed) < a.NonceSize() {
			return "", errors.New("模型凭据损坏")
		}
		key, e := a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], []byte(p.ID))
		if e != nil {
			return "", errors.New("无法解密模型凭据")
		}
		return string(key), nil
	}
	return "", nil
}
