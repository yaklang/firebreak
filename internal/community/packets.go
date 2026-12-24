package community

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yaklang/firebreak/policy"
)

// The SDK owns the buffer and dispatches the corresponding digest asynchronously.
// This short bounded hand-off never waits on SQLite or the analytics worker.
type packetTap interface {
	SetLocalSecVecPacketSink(func(string, []byte, policy.SecVecCapture))
}
type packetBuffer struct {
	mu      sync.Mutex
	pending map[string]pendingPacket
	size    int
}
type pendingPacket struct {
	wire    []byte
	at      time.Time
	partial bool
}

// Keep the engine's input, separately from the long-lived event. Old rows have
// no original flag and contain only the masked text written by earlier versions.
type localPacket struct {
	Wire     string `json:"wire"`
	Partial  bool   `json:"partial"`
	Original bool   `json:"original,omitempty"`
	// Invalid UTF-8 cannot round-trip through a JSON string. Retain the actual
	// bytes as well so the viewer can still locate the engine's byte ranges.
	WireBytes []byte `json:"wireBytes,omitempty"`
}

const (
	localPacketLimit = policy.SecVecMaxPacket
	pendingByteLimit = 8 << 20
)

func packetCutoff() int64 { return time.Now().Add(-24 * time.Hour).Unix() }

func (b *packetBuffer) capture(id string, wire []byte, state policy.SecVecCapture) {
	if id == "" || len(wire) == 0 || !b.mu.TryLock() {
		return
	}
	defer b.mu.Unlock()
	n := min(len(wire), localPacketLimit)
	if _, exists := b.pending[id]; exists || len(b.pending) >= 512 || b.size+n > pendingByteLimit {
		return
	}
	if b.pending == nil {
		b.pending = make(map[string]pendingPacket)
	}
	b.pending[id] = pendingPacket{bytes.Clone(wire[:n]), time.Now(), state != policy.CaptureComplete || len(wire) > n}
	b.size += n
}

func (b *packetBuffer) expirePackets() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, p := range b.pending {
		if time.Since(p.at) > time.Minute {
			b.size -= len(p.wire)
			clear(p.wire)
			delete(b.pending, id)
		}
	}
}

func (b *packetBuffer) takePacket(id string) []byte {
	b.mu.Lock()
	p, ok := b.pending[id]
	delete(b.pending, id)
	b.size -= len(p.wire)
	b.mu.Unlock()
	if !ok {
		return nil
	}
	defer clear(p.wire)
	packet := localPacket{Wire: string(p.wire), Partial: p.partial, Original: true}
	if !utf8.Valid(p.wire) {
		packet.WireBytes = p.wire
	}
	data, _ := json.Marshal(packet)
	return data
}

// Never put the target or payload in detections, model prompts or CLI events.
// Build the preview only on an administrator's bounded page of live packets.
type requestPreview struct {
	Target       string `json:"target"`
	TargetOffset *int   `json:"targetOffset,omitempty"`
	Location     string `json:"location,omitempty"`
	Payload      string `json:"payload,omitempty"`
	Localized    bool   `json:"localized,omitempty"`
}

func previewText(s string) string {
	const limit = 2048
	if len(s) <= limit {
		return s
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}

func previewPacket(data []byte, obs httpSummary) *requestPreview {
	var packet localPacket
	if len(data) == 0 || json.Unmarshal(data, &packet) != nil {
		return nil
	}
	wire := packet.Wire
	if len(packet.WireBytes) != 0 {
		wire = string(packet.WireBytes)
	}
	line, _, _ := strings.Cut(wire, "\r\n")
	method, rest, ok := strings.Cut(line, " ")
	target, _, found := strings.Cut(rest, " ")
	if !ok || !found || target == "" {
		return nil
	}
	req := &requestPreview{Target: previewText(target)}
	span := obs.Result.Evidence
	if span.Start >= 0 && span.End > span.Start && span.End <= len(wire) &&
		(packet.Partial || obs.Result.Coverage.InputBytes == len(wire)) {
		req.Location = span.Field.Location
		req.Payload = previewText(wire[span.Start:span.End])
		req.Localized = span.Localized
		// The same value may appear in multiple parameters. Do not guess a
		// match from text equality or the order of query parameters.
		base := len(method) + 1
		offset := span.Start - base
		if offset >= 0 && span.End-base <= len(target) && span.End-base <= len(req.Target) &&
			strings.HasPrefix(req.Target[offset:], req.Payload) {
			req.TargetOffset = &offset
		}
	}
	return req
}
