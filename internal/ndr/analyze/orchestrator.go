package analyze

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/yaklang/shark"
)

// Orchestrator dispatches FlowRecords, ProtocolEvents, and periodic window ticks
// across all registered Analyzer plugins.
type Orchestrator struct {
	mu        sync.RWMutex
	analyzers []Analyzer
}

func NewOrchestrator(initial ...Analyzer) *Orchestrator {
	o := &Orchestrator{}
	for _, a := range initial {
		if a != nil {
			o.Register(a)
		}
	}
	return o
}

func (o *Orchestrator) Register(a Analyzer) {
	if a == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, existing := range o.analyzers {
		if existing.ID() == a.ID() {
			o.analyzers[i] = a
			return
		}
	}
	o.analyzers = append(o.analyzers, a)
}

func (o *Orchestrator) snapshot() []Analyzer {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make([]Analyzer, len(o.analyzers))
	copy(out, o.analyzers)
	return out
}

func (o *Orchestrator) DispatchFlow(ctx context.Context, sourceID string, flow *shark.FlowRecord) []Signal {
	if flow == nil {
		return nil
	}
	var out []Signal
	for _, a := range o.snapshot() {
		if a.Scopes()&ScopeFlow == 0 {
			continue
		}
		sigs, err := a.AnalyzeFlow(ctx, sourceID, flow)
		if err == nil && len(sigs) > 0 {
			out = append(out, sigs...)
		}
	}
	return out
}

func (o *Orchestrator) DispatchProtocolEvent(ctx context.Context, sourceID string, ev *shark.Event) []Signal {
	if ev == nil {
		return nil
	}
	var out []Signal
	for _, a := range o.snapshot() {
		if a.Scopes()&ScopeProtocolEvent == 0 {
			continue
		}
		sigs, err := a.AnalyzeProtocolEvent(ctx, sourceID, ev)
		if err == nil && len(sigs) > 0 {
			out = append(out, sigs...)
		}
	}
	return out
}

func (o *Orchestrator) DispatchTick(ctx context.Context, now time.Time) []Signal {
	var out []Signal
	for _, a := range o.snapshot() {
		if a.Scopes()&ScopeTick == 0 {
			continue
		}
		sigs, err := a.OnTick(ctx, now)
		if err == nil && len(sigs) > 0 {
			out = append(out, sigs...)
		}
	}
	return out
}

func (o *Orchestrator) Stats() []AnalyzerStats {
	list := o.snapshot()
	out := make([]AnalyzerStats, 0, len(list))
	for _, a := range list {
		out = append(out, a.Stats())
	}
	return out
}

func (o *Orchestrator) Close() error {
	var errs []error
	for _, a := range o.snapshot() {
		if err := a.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
