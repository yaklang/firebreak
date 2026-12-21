// Package contracts defines the in-process, transport-independent Edge boundary.
package contracts

import (
	"encoding/json"
	"time"
)

type Policy struct {
	Revision  int64  `json:"revision"`
	Site      string `json:"site"`
	Mode      string `json:"mode"`
	Origin    string `json:"origin,omitempty"`
	Enforce   bool   `json:"enforce"`
	DecoyPath string `json:"decoyPath,omitempty"`
}

const (
	WAF      = "waf"
	Honeypot = "honeypot"
)

type PolicySource interface{ Current() Policy }
type Capability struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// Event is an allow-list. Packet contents, IPs, request headers and URLs stay out of it.
type Event struct {
	ID      string           `json:"id"`
	Time    time.Time        `json:"time"`
	Kind    string           `json:"kind"`
	Result  DetectionResult  `json:"result"`
	Session *HoneypotSession `json:"session,omitempty"`
}
type DetectionResult struct {
	Action    string         `json:"action"`
	Suggested string         `json:"suggested,omitempty"`
	Evidence  Evidence       `json:"evidence"`
	Semantic  *SecVecVerdict `json:"secvec,omitempty"`
}
type Evidence struct {
	Rule     string `json:"rule,omitempty"`
	Revision int    `json:"revision,omitempty"`
	Severity string `json:"severity,omitempty"`
	Coverage string `json:"coverage"`
}
type SecVecVerdict struct {
	// HTTP is the local, attributed observation. It contains scores, field
	// indexes and a quantized field vector, never the original HTTP fields.
	ClassCN     string          `json:"classCn,omitempty"`
	Confidence  float32         `json:"confidence,omitempty"`
	AttackID    string          `json:"attackId,omitempty"`
	Tactic      string          `json:"attackTacticCn,omitempty"`
	HTTP        json.RawMessage `json:"httpObservation,omitempty"`
	Tier        string          `json:"tier"`
	CWE         string          `json:"cwe,omitempty"`
	Credibility float32         `json:"credibility"`
}
type HoneypotSession struct {
	ID string `json:"id"`
}
type EventSink interface{ TryRecord(Event) bool }

// Feedback is the complete preview and wire format. No free-form request fields.
type Feedback struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Engine   string `json:"engine"`
	Rule     string `json:"rule,omitempty"`
	Revision int    `json:"revision,omitempty"`
	Tier     string `json:"tier,omitempty"`
	Coverage string `json:"coverage"`
	Training bool   `json:"training"`
}
