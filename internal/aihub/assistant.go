package aihub

import "context"

// Assist runs the console's yaklang ReAct loop via AssistStream, forwarding
// final answer text deltas to emit while preserving the controller-enforced
// read-only action boundaries.
func (s Store) Assist(ctx context.Context, tier string, msgs []Message, emit func(string) error) (Result, error) {
	return s.AssistStream(ctx, tier, msgs, func(ev StreamEvent) error {
		if ev.Kind == "delta" && emit != nil && ev.Text != "" {
			return emit(ev.Text)
		}
		return nil
	})
}
