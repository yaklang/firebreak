package aihub

import (
	"context"
	"sync"

	"github.com/yaklang/yaklang/common/ai/aispec"
)

// Counts actual outgoing model requests, including retries. Missing provider
// counters remain unknown. Streaming events from one response are cumulative.
type Usage struct {
	Rounds        int `json:"rounds"`
	Reported      int `json:"reported"`
	Tokens        int `json:"tokens"`
	CacheReports  int `json:"cacheReports"`
	CachedInput   int `json:"cachedInput"`
	MeasuredInput int `json:"measuredInput"`
	Reused        int `json:"reused"`
	Patterns      int `json:"patterns"`
}
type usageKey struct{}
type usageMonitor struct {
	mu      sync.Mutex
	value   *Usage
	changed func()
	parent  *usageMonitor
}

func MonitorUsage(ctx context.Context, value *Usage, changed func()) context.Context {
	var parent *usageMonitor
	if ctx != nil {
		parent, _ = ctx.Value(usageKey{}).(*usageMonitor)
	}
	return context.WithValue(ctx, usageKey{}, &usageMonitor{value: value, changed: changed, parent: parent})
}

type providerUsage struct {
	Total         *int `json:"total_tokens"`
	Prompt        *int `json:"prompt_tokens"`
	Input         *int `json:"input_tokens"`
	Completion    *int `json:"completion_tokens"`
	Output        *int `json:"output_tokens"`
	Hit           *int `json:"prompt_cache_hit_tokens"`
	Miss          *int `json:"prompt_cache_miss_tokens"`
	PromptDetails struct {
		Cached *int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputDetails struct {
		Cached *int `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

func (p providerUsage) merge(u *Usage) {
	input, output, cached := p.Prompt, p.Completion, p.Hit
	if input == nil {
		input = p.Input
	}
	if input == nil && p.Hit != nil && p.Miss != nil {
		n := *p.Hit + *p.Miss
		input = &n
	}
	if output == nil {
		output = p.Output
	}
	total := p.Total
	if total == nil && input != nil && output != nil {
		n := *input + *output
		total = &n
	}
	if total != nil && *total >= 0 {
		u.Reported = 1
		u.Tokens = max(u.Tokens, *total)
	}
	if cached == nil {
		cached = p.PromptDetails.Cached
	}
	if cached == nil {
		cached = p.InputDetails.Cached
	}
	if input != nil && cached != nil && *cached >= 0 && *input >= *cached {
		u.CacheReports = 1
		u.MeasuredInput = max(u.MeasuredInput, *input)
		u.CachedInput = max(u.CachedInput, *cached)
	}
}

func UpdateUsage(ctx context.Context, update func(*Usage)) {
	if ctx == nil {
		return
	}
	for m, _ := ctx.Value(usageKey{}).(*usageMonitor); m != nil; m = m.parent {
		m.mu.Lock()
		update(m.value)
		changed := m.changed
		m.mu.Unlock()
		if changed != nil {
			changed()
		}
	}
}

// RecordChatUsage merges yaklang's aispec.ChatUsage metrics into the active
// context Usage monitor.
func RecordChatUsage(ctx context.Context, cu *aispec.ChatUsage) {
	if cu == nil {
		return
	}
	var p providerUsage
	if cu.TotalTokens > 0 {
		v := cu.TotalTokens
		p.Total = &v
	}
	if cu.PromptTokens > 0 {
		v := cu.PromptTokens
		p.Prompt = &v
	}
	if cu.CompletionTokens > 0 {
		v := cu.CompletionTokens
		p.Completion = &v
	}
	if cu.PromptTokensDetails != nil && cu.PromptTokensDetails.CachedTokens > 0 {
		v := cu.PromptTokensDetails.CachedTokens
		p.PromptDetails.Cached = &v
	}
	UpdateUsage(ctx, func(u *Usage) {
		p.merge(u)
	})
}

// SnapshotUsage returns a lock-safe value copy of the tracked Usage for ctx.
func SnapshotUsage(ctx context.Context) Usage {
	if ctx == nil {
		return Usage{}
	}
	m, ok := ctx.Value(usageKey{}).(*usageMonitor)
	if !ok || m == nil || m.value == nil {
		return Usage{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.value
}
