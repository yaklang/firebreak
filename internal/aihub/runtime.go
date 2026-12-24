package aihub

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yaklang/yaklang/common/ai/aid/aicommon"
	"github.com/yaklang/yaklang/common/ai/aid/aireact"
	"github.com/yaklang/yaklang/common/ai/aid/aireact/reactloops"
	"github.com/yaklang/yaklang/common/ai/aid/aitool/buildinaitools"
)

type InvokerOptions struct {
	Tier            string
	MaxIterations   int
	MaxCalls        int
	NativeTools     bool
	ExtraImages     []string
	OnModelSelected func(string)
	OnFatal         func(error)
}

// ProfileUsesNativeTools reports whether a profile should advertise native function-calling schemas.
func ProfileUsesNativeTools(p Profile) bool {
	return nativeToolsForProfile(p)
}

func nativeToolsForProfile(p Profile) bool {
	return p.EnableNativeTools
}

func (s Store) workDir() string {
	if s.KeyDir != "" {
		dir := filepath.Join(s.KeyDir, "ai-work")
		if os.MkdirAll(dir, 0o700) == nil {
			return dir
		}
	}
	return os.TempDir()
}

// baseConfigOptions constructs a strict, sandboxed aicommon.Config for embedded
// FireBreak usage: no Yakit DB runtime, no Yakit pentest tools, no MCP servers,
// no auto-skills written to disk, and no Yakit memory triage SQLite files.
func (s Store) baseConfigOptions(
	ctx context.Context,
	cfg Config,
	emitter *aicommon.Emitter,
	opts InvokerOptions,
) []aicommon.ConfigOption {
	maxIter := opts.MaxIterations
	if maxIter <= 0 {
		maxIter = 10
	}
	maxCalls := max(maxIter*3, 12)
	if opts.MaxCalls > 0 {
		maxCalls = opts.MaxCalls
	}
	qualityCB, speedCB, visionCB, originalCB := s.newAICallbacks(ctx, cfg, opts.Tier, opts.ExtraImages, opts.OnModelSelected, opts.OnFatal, maxCalls)
	emptyToolMgr := buildinaitools.NewToolManagerByToolGetter(nil, buildinaitools.WithOnlyTools())

	configOpts := []aicommon.ConfigOption{
		aicommon.WithContext(ctx),
		aicommon.WithDisableCreateDBRuntime(true),
		aicommon.WithDisableAutoSkills(true),
		aicommon.WithDisallowMCPServers(true),
		aicommon.WithDisableToolUse(true),
		aicommon.WithDisableMemoryTriage(true),
		aicommon.WithNoOpMemoryTriage(),
		aicommon.WithDisablePerception(true),
		aicommon.WithDisableIntentRecognition(true),
		aicommon.WithDisableSessionTitleGeneration(true),
		aicommon.WithDisableWebSearch(true),
		aicommon.WithDisableDynamicPlanning(true),
		aicommon.WithDisableIncreaseIteration(true),
		aicommon.WithDisableEnhanceDirectlyAnswer(true),
		aicommon.WithAllowRequireForUserInteract(false),
		aicommon.WithAgreeAuto(),
		aicommon.WithAiToolManager(emptyToolMgr),
		aicommon.WithWorkdir(s.workDir()),
		aicommon.WithMaxIterationCount(int64(maxIter)),
		aicommon.WithEnableFunctionCallMode(opts.NativeTools),
		aicommon.WithAIAutoRetry(0),
		aicommon.WithAITransactionAutoRetry(2),
		aicommon.WithFastAICallback(originalCB),
		aicommon.WithQualityPriorityAICallback(qualityCB),
		aicommon.WithSpeedPriorityAICallback(speedCB),
		aicommon.WithVisionPriorityAICallback(visionCB),
	}
	if emitter != nil {
		configOpts = append(configOpts, aicommon.WithEmitter(emitter))
	}
	if testing.Testing() {
		configOpts = append(configOpts, aicommon.WithAIRetryWaitFunc(func(context.Context, time.Duration) error { return nil }))
	}
	return configOpts
}

// NewEmbeddedInvoker creates an isolated pure-invoker ReAct runtime with all
// Yakit desktop side effects and external tools strictly disabled.
func (s Store) NewEmbeddedInvoker(
	ctx context.Context,
	cfg Config,
	emitter *aicommon.Emitter,
	opts InvokerOptions,
) (aicommon.AITaskInvokeRuntime, error) {
	return aireact.BuildReActInvoker(ctx, s.baseConfigOptions(ctx, cfg, emitter, opts)...)
}

// EnforceBuiltInActions hard-prunes every non-whitelisted action (including
// Yakit maintenance/async/tool-calling helpers) from the loop registry so no
// external or unapproved action can appear in schemas or be dispatched.
func EnforceBuiltInActions(loop *reactloops.ReActLoop, allowed map[string]bool) {
	if loop == nil {
		return
	}
	for _, name := range loop.GetAllActionNames() {
		if !allowed[name] {
			loop.RemoveAction(name)
		}
	}
}

func enforceBuiltInActions(loop *reactloops.ReActLoop, allowed map[string]bool) {
	EnforceBuiltInActions(loop, allowed)
}
