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
// writer participates. Re-run the detached result adapter only for records we
// retain. ShadowInto returns a borrowed detection, copied before workspace reuse.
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
	det, shadow, err := d.ShadowInto(raw, cfg, nil, &w, secvec.HTTPShadowOptions{Input: input, Scores: retain})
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
	// Copy the top-K before DetectResultInto reuses the region workspace.
	type kept struct {
		index    int
		location secvec.ParamLocation
		vec      secvec.SQ8PVec2x
	}
	var fields []kept
	for _, f := range det.Regions.Fields {
		fields = append(fields, kept{f.Index, f.Location, secvec.PVec2x(f.Vector).QuantizeSQ8()})
	}
	result, err := d.DetectResultInto(raw, cfg, nil, &w, input)
	if err != nil {
		return nil, summary, err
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
	if f := result.Evidence.Field; f != nil && f.Rank > 0 && f.Rank <= len(fields) {
		v := fields[f.Rank-1]
		if v.index == f.Index && v.location == f.Location {
			out.FieldSQ8 = v.vec[:]
		}
	}
	return out, summary, nil
}
