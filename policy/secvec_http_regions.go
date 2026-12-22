//go:build minirehs_regions

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/yaklang/secvec"
)

const SecVecHTTPEnabled = true

var screenConfig = sync.OnceValues(secvec.DefaultHTTPScreenConfig)

// Do not queue the proxy behind a burst of expensive requests. Workspaces own
// scratch/native buffers; closing each one also releases any borrowed packet.
var httpSlots = make(chan struct{}, 3)

// InspectSecVecHTTP performs local, bounded inference. No HTTP client or policy
// writer participates. Retained reports share a single scored scan with
// shadow telemetry. Only the attributed vector leaves the workspace.
func InspectSecVecHTTP(raw []byte, state SecVecCapture, retain bool) (out *SecVecHTTP, summary SecVecHTTPStats, err error) {
	if len(raw) == 0 || len(raw) > SecVecMaxPacket {
		return nil, summary, errors.New("HTTP 样本需要 1–131072 字节")
	}
	var input secvec.HTTPInputState
	switch state {
	case CaptureComplete:
		input = secvec.HTTPInputComplete
	case CapturePartial:
		input = secvec.HTTPInputPartial
	case CaptureUnknown:
		input = secvec.HTTPInputUnknown
	default:
		return nil, summary, errors.New("采集状态无效")
	}
	select {
	case httpSlots <- struct{}{}:
		defer func() { <-httpSlots }()
	default:
		return nil, summary, ErrSecVecBusy
	}
	defer func() {
		if recover() != nil {
			out = nil
			summary = SecVecHTTPStats{}
			err = fmt.Errorf("SecVec HTTP 研判异常")
		}
	}()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		return nil, summary, err
	}
	cfg, err := screenConfig()
	if err != nil {
		return nil, summary, err
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
	var det secvec.HTTPDetection
	var shadow secvec.HTTPShadowDecision
	var result secvec.DetectionResult
	if retain {
		det, shadow, result, err = d.ShadowResultInto(raw, cfg, nil, &w, input)
	} else {
		det, shadow, err = d.ShadowInto(raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: input})
	}
	if err != nil {
		return nil, summary, err
	}
	summary.Evaluated = 1
	if det.Alert {
		summary.Alerts = 1
	}
	if shadow.Action == secvec.HTTPReview {
		summary.Review = 1
	}
	if input != secvec.HTTPInputComplete || det.Incomplete || shadow.Issues != 0 || shadow.Status&secvec.HTTPStatusIncomplete != 0 {
		summary.Incomplete = 1
	}
	if shadow.WouldBlock() {
		summary.WouldBlock = 1
	}
	if !retain {
		return nil, summary, nil
	}
	rec, err := result.Recommend(secvec.DetectionPolicy{})
	if err != nil {
		return nil, summary, err
	}
	rawShadow, err := json.Marshal(shadow)
	if err != nil {
		return nil, summary, err
	}
	out = &SecVecHTTP{Version: SecVecVersion, Capture: state, Result: result, Recommend: rec, Shadow: rawShadow}
	if f := result.Evidence.Field; f != nil && f.Rank > 0 && f.Rank <= len(det.Regions.Fields) {
		v := &det.Regions.Fields[f.Rank-1]
		if v.Index == f.Index && v.Location == f.Location {
			vec := secvec.PVec2x(v.Vector).QuantizeSQ8()
			out.FieldSQ8 = vec[:]
		}
	}
	return out, summary, nil
}
