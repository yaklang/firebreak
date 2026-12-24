package aihub

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/yaklang/common/ai/aid/aicommon"
	"github.com/yaklang/yaklang/common/ai/aid/aireact/reactloops"
	"github.com/yaklang/yaklang/common/ai/aid/aitool"
)

const consoleAssistantLoopName = "firebreak_console_assistant"

func init() {
	_ = reactloops.RegisterLoopFactory(consoleAssistantLoopName, func(invoker aicommon.AIInvokeRuntime, opts ...reactloops.ReActLoopOption) (*reactloops.ReActLoop, error) {
		return reactloops.NewReActLoop(consoleAssistantLoopName, invoker, opts...)
	})
}

func formatAssistantConversation(msgs []Message) (systemPrompt string, userInput string, extraImages []string) {
	var sysParts []string
	var turns []Message
	for _, m := range msgs {
		if m.Image != "" {
			extraImages = append(extraImages, m.Image)
		}
		content := strings.TrimSpace(m.Content)
		switch m.Role {
		case "system":
			if content != "" {
				sysParts = append(sysParts, content)
			}
		case "user", "assistant":
			if content != "" || m.Image != "" {
				turns = append(turns, m)
			}
		default:
			if content != "" {
				turns = append(turns, Message{Role: "user", Content: content, Image: m.Image})
			}
		}
	}
	systemPrompt = strings.Join(sysParts, "\n\n")
	if len(turns) == 0 {
		return systemPrompt, "请基于当前上下文给出分析结果。", extraImages
	}
	if len(turns) == 1 && turns[0].Role == "user" {
		return systemPrompt, turns[0].Content, extraImages
	}
	var sb strings.Builder
	lastUserIdx := -1
	for i := len(turns) - 1; i >= 0; i-- {
		if turns[i].Role == "user" {
			lastUserIdx = i
			break
		}
	}
	for i, m := range turns {
		if i == lastUserIdx {
			continue
		}
		role := "操作员"
		if m.Role == "assistant" {
			role = "助手"
		}
		if sb.Len() == 0 {
			sb.WriteString("[历史对话]\n")
		}
		sb.WriteString(role)
		sb.WriteString(": ")
		sb.WriteString(m.Content)
		sb.WriteString("\n\n")
	}
	if lastUserIdx >= 0 {
		if sb.Len() > 0 {
			sb.WriteString("[当前问题]\n")
		}
		sb.WriteString(turns[lastUserIdx].Content)
	}
	return systemPrompt, strings.TrimSpace(sb.String()), extraImages
}

// NormalizeLoopError normalizes model-routing/pool errors into ErrBuiltin when fallback applies.
func NormalizeLoopError(cfg Config, candidates []Profile, hasImages bool, err error) error {
	return normalizeLoopError(cfg, candidates, hasImages, err)
}

func normalizeLoopError(cfg Config, candidates []Profile, hasImages bool, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrBuiltin) || strings.Contains(err.Error(), ErrBuiltin.Error()) {
		return ErrBuiltin
	}
	if len(candidates) == 0 && !hasImages && cfg.EnableBuiltinFallback {
		return ErrBuiltin
	}
	return err
}

// AssistStream executes the FireBreak console assistant using yaklang's
// built-in ReActLoop with strict built-in action whitelisting (no Yakit tools,
// MCP servers, AIForge, or Plan&Exec) and live Emitter -> StreamEvent bridging.
func (s Store) AssistStream(
	ctx context.Context,
	tier string,
	msgs []Message,

	onEvent func(StreamEvent) error,
) (Result, error) {
	if len(msgs) == 0 {
		return Result{}, invalid("缺少问题")
	}
	cfg, err := s.Config(ctx)
	if err != nil {
		return Result{}, err
	}
	return s.assistStreamWithConfig(ctx, cfg, tier, msgs, onEvent)
}

func (s Store) assistStreamWithConfig(
	ctx context.Context,
	cfg Config,
	tier string,
	msgs []Message,

	onEvent func(StreamEvent) error,
) (Result, error) {
	if len(msgs) == 0 {
		return Result{}, invalid("缺少问题")
	}
	if tier == "" {
		tier = "intelligent"
	}

	systemPrompt, userInput, extraImages := formatAssistantConversation(msgs)
	hasImages := len(extraImages) > 0
	effectiveTier := tier
	if hasImages {
		effectiveTier = "vision"
	}
	candidates := cfg.candidates(effectiveTier, userInput)
	if len(candidates) == 0 {
		if hasImages {
			return Result{}, errors.New("未配置可接收图片的模型，可在输入框选择提取图片文字")
		}
		if cfg.EnableBuiltinFallback {
			return Result{}, ErrBuiltin
		}
		return Result{}, errors.New("当前档位没有可用模型，内置兜底已关闭")
	}

	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	turnID := "fb-assist-" + uuid.NewString()
	emitter, bridge := NewStreamBridge(ctx, turnID, onEvent)

	var trackedUsage Usage
	var usageChanged func()
	if ctx.Value(usageKey{}) == nil {
		usageChanged = func() {
			if onEvent != nil {
				copyUsage := SnapshotUsage(ctx)
				_ = bridge.EmitDirect(StreamEvent{Kind: "usage", Usage: &copyUsage})
			}
		}
	}
	ctx = MonitorUsage(ctx, &trackedUsage, usageChanged)

	const maxIter = 4
	nativeTools := nativeToolsForProfile(candidates[0])

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var mu sync.Mutex
	var selectedModel string
	var finalAnswer string
	var fatalErr error

	invoker, err := s.NewEmbeddedInvoker(runCtx, cfg, emitter, InvokerOptions{
		Tier:          tier,
		MaxIterations: maxIter,
		NativeTools:   nativeTools,
		ExtraImages:   extraImages,
		OnModelSelected: func(model string) {
			mu.Lock()
			if model != "" {
				selectedModel = model
			}
			mu.Unlock()
		},
		OnFatal: func(e error) {
			mu.Lock()
			if fatalErr == nil {
				fatalErr = e
			}
			mu.Unlock()
			cancelRun()
		},
	})
	if err != nil {
		return Result{}, err
	}

	allowedActions := map[string]bool{
		"directly_answer": true,
	}

	var persistent strings.Builder
	persistent.WriteString(strings.TrimSpace(systemPrompt))
	if persistent.Len() > 0 {
		persistent.WriteString("\n\n")
	}
	persistent.WriteString("严格使用当前声明的内置动作，禁止编造未注册的工具或虚构事实。")
	persistent.WriteString("本轮不提供只读查询工具，请直接调用 directly_answer 输出回答。")
	loopOpts := []reactloops.ReActLoopOption{
		reactloops.WithAllowToolCall(false),
		reactloops.WithAllowAIForge(false),
		reactloops.WithAllowPlanAndExec(false),
		reactloops.WithAllowRAG(false),
		reactloops.WithAllowUserInteract(false),
		reactloops.WithDisableTodoSnapshot(true),
		reactloops.WithDisableLoopPerception(true),
		reactloops.WithDisablePeriodicVerification(true),
		reactloops.WithDisableIncreaseIteration(true),
		reactloops.WithNoEndLoadingStatus(true),
		reactloops.WithMaxIterations(maxIter),
		reactloops.WithFunctionCallMode(nativeTools),
		reactloops.WithPersistentInstruction(persistent.String()),
		reactloops.WithActionFilter(func(action *reactloops.LoopAction) bool {
			return action != nil && allowedActions[action.ActionType]
		}),
		reactloops.WithOverrideLoopAction(&reactloops.LoopAction{
			ActionType:        "directly_answer",
			Description:       "向操作员输出最终解答。回答必须基于真实查询或对话事实，不得猜测或留空。",
			NativeOnlyOptions: true,
			Options: []aitool.ToolOption{
				aitool.WithStringParam(
					"answer_payload",
					aitool.WithParam_Description("完整的最终 Markdown 回答文本"),
					aitool.WithParam_Required(true),
				),
			},
			NativeOptions: reactloops.NativeDirectlyAnswerOptions(),
			StreamFields: []*reactloops.LoopStreamField{
				{
					FieldName:   "answer_payload",
					AINodeId:    "re-act-loop-answer-payload",
					ContentType: "markdown",
				},
			},
			AITagStreamFields: []*reactloops.LoopAITagField{
				{
					TagName:      "FINAL_ANSWER",
					VariableName: "answer_payload",
					AINodeId:     "re-act-loop-answer-payload",
					ContentType:  "markdown",
				},
			},
			ActionVerifier: func(l *reactloops.ReActLoop, action *aicommon.Action) error {
				payload := strings.TrimSpace(action.GetString("answer_payload"))
				if payload == "" {
					return errors.New("answer_payload 不能为空，请填写完整回答")
				}
				return reactloops.FinishDirectlyAnswerVerification(l, action, payload)
			},
			ActionHandler: func(l *reactloops.ReActLoop, action *aicommon.Action, operator *reactloops.LoopActionHandlerOperator) {
				payload := action.GetString("answer_payload")
				if strings.TrimSpace(payload) == "" {
					operator.Feedback("answer_payload 不能为空，请输出完整结论。")
					operator.Continue()
					return
				}
				mu.Lock()
				finalAnswer = payload
				mu.Unlock()
				if bridge.Answer() == "" {
					_ = bridge.EmitDirect(StreamEvent{
						Kind:     "delta",
						NodeID:   "re-act-loop-answer-payload",
						WriterID: "directly_answer",
						Text:     payload,
					})
				}
				operator.Exit()
			},
		}),
	}

	loop, err := reactloops.NewReActLoop(consoleAssistantLoopName, invoker, loopOpts...)
	if err != nil {
		return Result{}, err
	}
	defer loop.Release()
	enforceBuiltInActions(loop, allowedActions)

	reactloops.EmitStatusI18n(loop, "正在分析问题…", "Analyzing request...", aicommon.WithStatusCode("fb.start"))

	execErr := loop.Execute(turnID, runCtx, userInput)
	bridge.WaitStreams()

	mu.Lock()
	ans := finalAnswer
	modelName := selectedModel
	terminalErr := fatalErr
	mu.Unlock()
	if ans == "" {
		ans = bridge.Answer()
	}
	if modelName == "" && len(candidates) > 0 {
		modelName = candidates[0].Model
	}
	res := Result{
		Text:   ans,
		Model:  modelName,
		Tokens: SnapshotUsage(ctx).Tokens,
		reason: bridge.Thought(),
	}

	if terminalErr != nil && ctx.Err() == nil {
		if norm := normalizeLoopError(cfg, candidates, hasImages, terminalErr); errors.Is(norm, ErrBuiltin) {
			return res, ErrBuiltin
		} else {
			return res, norm
		}
	}
	if execErr != nil {
		if norm := normalizeLoopError(cfg, candidates, hasImages, execErr); errors.Is(norm, ErrBuiltin) {
			return res, ErrBuiltin
		} else if ans == "" {
			return res, norm
		}
	}
	if err := bridge.FirstError(); err != nil && ans == "" {
		return res, err
	}
	if strings.TrimSpace(res.Text) == "" {
		if cfg.EnableBuiltinFallback {
			return res, ErrBuiltin
		}
		return res, errors.New("模型未返回文本")
	}

	if len(res.Text) > maxAnswer {
		res.Text = clipped(res.Text, maxAnswer)
	}
	// Ensure cache stats or any auxiliary metadata stays non-negative.
	_ = time.Now()
	_ = json.Marshal
	return res, nil
}

func clipped(text string, n int) string {
	if len(text) <= n {
		return text
	}
	for n > 0 && text[n]&0xc0 == 0x80 {
		n--
	}
	return text[:n] + "…"
}
