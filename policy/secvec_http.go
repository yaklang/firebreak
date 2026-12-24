package policy

import (
	"encoding/json"
	"errors"

	"github.com/yaklang/secvec"
)

const SecVecVersion = "0.4.0"
const SecVecBuiltin = "builtin-v" + SecVecVersion
const SecVecMaxPacket = 128 << 10

// Capture refers to the normalized packet passed to SecVec, not the original
// socket. Never infer completeness from an untrusted HTTP header.
type SecVecCapture string

const (
	CaptureComplete SecVecCapture = "complete"
	CaptureUnknown  SecVecCapture = "unknown"
	CapturePartial  SecVecCapture = "partial"
)

var ErrSecVecBusy = errors.New("SecVec 分析繁忙，请稍后重试")
var ErrSecVecUnavailable = errors.New("当前构建未启用 SecVec HTTP 研判")

// SecVecHTTP is advisory telemetry. It is never mapped to a firewall decision.
// Retain an attributed field vector only; names, cookies and payloads stay local.
// RawMessage lets older/no-region builds relay a newer shadow result intact.
type SecVecHTTP struct {
	Version   string                 `json:"version"`
	Capture   SecVecCapture          `json:"capture"`
	Result    secvec.DetectionResult `json:"result"`
	Recommend secvec.Recommendation  `json:"recommend"`
	Shadow    json.RawMessage        `json:"shadow"`
	FieldSQ8  []int8                 `json:"fieldSq8,omitempty"`
}
type SecVecHTTPStats struct {
	Evaluated  uint64 `json:"evaluated"`
	Alerts     uint64 `json:"alerts"`
	Review     uint64 `json:"review"`
	Incomplete uint64 `json:"incomplete"`
	WouldBlock uint64 `json:"wouldBlock"`
	Skipped    uint64 `json:"skipped"`
	Errors     uint64 `json:"errors"`
}
