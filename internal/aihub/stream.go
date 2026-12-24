package aihub

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/yaklang/yaklang/common/ai/aid/aicommon"
	"github.com/yaklang/yaklang/common/schema"
)

const maxThoughtBytes = 16 << 10

type StatusInfo struct {
	Text    string `json:"text"`
	Code    string `json:"code,omitempty"`
	Current int64  `json:"current,omitempty"`
	Total   int64  `json:"total,omitempty"`
}

type StreamEvent struct {
	Kind     string      `json:"kind"` // "status" | "thought" | "delta" | "step" | "action_log" | "usage" | "reference"
	NodeID   string      `json:"nodeId,omitempty"`
	WriterID string      `json:"writerId,omitempty"`
	Text     string      `json:"text,omitempty"`
	Step     *Step       `json:"step,omitempty"`
	Usage    *Usage      `json:"usage,omitempty"`
	Status   *StatusInfo `json:"status,omitempty"`
}

type writerMeta struct {
	nodeID   string
	isReason bool
}

// StreamBridge translates yaklang aicommon.Emitter events into bounded,
// serialized FireBreak StreamEvents suitable for SSE delivery.
type StreamBridge struct {
	ctx                 context.Context
	mu                  sync.Mutex
	onEvent             func(StreamEvent) error
	writers             map[string]writerMeta
	emitter             *aicommon.Emitter
	thought             strings.Builder
	answer              strings.Builder
	result              string
	firstErr            error
	suppressAnswerDelta bool
}

func NewStreamBridge(ctx context.Context, turnID string, onEvent func(StreamEvent) error) (*aicommon.Emitter, *StreamBridge) {
	if ctx == nil {
		ctx = context.Background()
	}
	b := &StreamBridge{
		ctx:     ctx,
		onEvent: onEvent,
		writers: make(map[string]writerMeta),
	}
	b.emitter = aicommon.NewEmitter(turnID, b.handleOutputEvent)
	return b.emitter, b
}

func (b *StreamBridge) SetSuppressAnswerDelta(suppress bool) {
	b.mu.Lock()
	b.suppressAnswerDelta = suppress
	b.mu.Unlock()
}

func (b *StreamBridge) EmitDirect(ev StreamEvent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ev.Kind == "delta" && ev.Text != "" {
		if b.answer.Len()+len(ev.Text) > maxAnswer {
			err := errors.New("模型输出超过长度限制")
			if b.firstErr == nil {
				b.firstErr = err
			}
			return err
		}
		b.answer.WriteString(ev.Text)
	}
	if b.onEvent == nil {
		return nil
	}
	if err := b.onEvent(ev); err != nil {
		if b.firstErr == nil {
			b.firstErr = err
		}
		return err
	}
	return nil
}

func (b *StreamBridge) WaitStreams() {
	if b != nil && b.emitter != nil {
		b.emitter.WaitForStream()
	}
}

func (b *StreamBridge) Answer() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.answer.Len() > 0 {
		return b.answer.String()
	}
	return b.result
}

func (b *StreamBridge) Thought() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.thought.String()
}

func (b *StreamBridge) FirstError() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.firstErr
}

func (b *StreamBridge) handleOutputEvent(e *schema.AiOutputEvent) (*schema.AiOutputEvent, error) {
	if e == nil {
		return nil, nil
	}
	if b.ctx.Err() != nil {
		return e, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if e.IsSystem && e.Type != schema.EVENT_TYPE_STRUCTURED && e.Type != schema.EVENT_TYPE_STREAM && e.Type != schema.EVENT_TYPE_STREAM_START {
		return e, nil
	}

	switch e.Type {
	case schema.EVENT_TYPE_STREAM_START:
		if writerID := e.GetStreamEventWriterId(); writerID != "" {
			isReason := e.IsReason || e.NodeId == "re-act-loop-thought" || e.NodeId == "thought"
			b.writers[writerID] = writerMeta{nodeID: e.NodeId, isReason: isReason}
			if isReason && b.thought.Len() > 0 && !strings.HasSuffix(b.thought.String(), "\n") {
				b.thought.WriteString("\n\n")
				if b.onEvent != nil {
					if err := b.onEvent(StreamEvent{Kind: "thought", NodeID: "re-act-loop-thought", Text: "\n\n"}); err != nil && b.firstErr == nil {
						b.firstErr = err
					}
				}
			}
		}
		return e, nil

	case schema.EVENT_TYPE_STRUCTURED:
		if e.NodeId == "status" {
			var payload aicommon.StatusPayload
			if json.Unmarshal(e.Content, &payload) == nil && payload.Value != "" && payload.Value != "end" {
				info := &StatusInfo{
					Text: payload.Value,
					Code: payload.Code,
				}
				if payload.Progress != nil {
					info.Current = payload.Progress.Current
					info.Total = payload.Progress.Total
				}
				if b.onEvent != nil {
					if err := b.onEvent(StreamEvent{Kind: "status", NodeID: e.NodeId, Status: info}); err != nil && b.firstErr == nil {
						b.firstErr = err
					}
				}
			}
		}
		return e, nil

	case schema.EVENT_TYPE_RESULT:
		var resPayload struct {
			Result json.RawMessage `json:"result"`
		}
		if json.Unmarshal(e.Content, &resPayload) == nil && len(resPayload.Result) > 0 {
			var s string
			if json.Unmarshal(resPayload.Result, &s) == nil {
				b.result = s
			}
		}
		return e, nil

	case schema.EVENT_TYPE_REFERENCE_MATERIAL:
		if b.onEvent != nil {
			var ref struct {
				Material string `json:"material"`
				Content  string `json:"content"`
			}
			_ = json.Unmarshal(e.Content, &ref)
			txt := ref.Content
			if txt == "" {
				txt = ref.Material
			}
			if txt != "" {
				if err := b.onEvent(StreamEvent{Kind: "reference", NodeID: e.NodeId, WriterID: e.GetStreamEventWriterId(), Text: txt}); err != nil && b.firstErr == nil {
					b.firstErr = err
				}
			}
		}
		return e, nil
	}

	if e.IsStream {
		delta := string(e.StreamDelta)
		if delta == "" {
			return e, nil
		}
		meta := b.writers[e.EventUUID]
		nodeID := e.NodeId
		if nodeID == "" {
			nodeID = meta.nodeID
		}
		isReason := e.IsReason || meta.isReason || nodeID == "re-act-loop-thought" || nodeID == "thought"

		var ev StreamEvent
		switch {
		case isReason:
			if b.thought.Len() < maxThoughtBytes {
				remain := maxThoughtBytes - b.thought.Len()
				if len(delta) <= remain {
					b.thought.WriteString(delta)
				} else {
					b.thought.WriteString(clipped(delta, remain))
				}
			}
			ev = StreamEvent{Kind: "thought", NodeID: "re-act-loop-thought", WriterID: e.EventUUID, Text: delta}

		case nodeID == "re-act-loop-answer-payload":
			if b.suppressAnswerDelta {
				return e, nil
			}
			if b.answer.Len()+len(delta) > maxAnswer {
				err := errors.New("模型输出超过长度限制")
				if b.firstErr == nil {
					b.firstErr = err
				}
				return e, err
			}
			b.answer.WriteString(delta)
			ev = StreamEvent{Kind: "delta", NodeID: nodeID, WriterID: e.EventUUID, Text: delta}

		case strings.HasPrefix(nodeID, "fb-"):
			ev = StreamEvent{Kind: "action_log", NodeID: nodeID, WriterID: e.EventUUID, Text: delta}

		default:
			// Ignore non-FireBreak internal loop noise (e.g. raw prelude text on loopName).
			return e, nil
		}

		if b.onEvent != nil {
			if err := b.onEvent(ev); err != nil {
				if b.firstErr == nil {
					b.firstErr = err
				}
				return e, err
			}
		}
	}
	return e, nil
}
