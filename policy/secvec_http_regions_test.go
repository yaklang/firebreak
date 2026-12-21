//go:build minirehs_regions

package policy

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSecVecHTTPObservation(t *testing.T) {
	raw := []byte("GET /?color=blue HTTP/1.1\r\nHost: shop.invalid\r\nCookie: private=never-echo-this\r\n\r\n")
	for _, state := range []SecVecCapture{CaptureComplete, CaptureUnknown, CapturePartial} {
		obs, stats, err := InspectSecVecHTTP(raw, state, true)
		if err != nil || obs == nil || stats.Evaluated != 1 || obs.Recommend.Block || obs.Version != SecVecVersion || !json.Valid(obs.Shadow) {
			t.Fatalf("observation %q: %+v / %+v / %v", state, obs, stats, err)
		}
		if state != CaptureComplete && (stats.Incomplete != 1 || stats.WouldBlock != 0) {
			t.Fatalf("invalid incomplete metrics: %+v", stats)
		}
		b, err := json.Marshal(obs)
		if err != nil || bytes.Contains(b, []byte("never-echo-this")) || bytes.Contains(b, []byte("shop.invalid")) {
			t.Fatal("observation leaked input or could not marshal")
		}
	}
	if x, s, e := InspectSecVecHTTP(raw, CaptureComplete, false); x != nil || e != nil || s.Evaluated != 1 {
		t.Fatal("summary mode retained input")
	}
	if _, _, e := InspectSecVecHTTP(raw, "bogus", true); e == nil {
		t.Fatal("invalid capture accepted")
	}
	if _, _, e := InspectSecVecHTTP(make([]byte, SecVecMaxPacket+1), CaptureComplete, true); e == nil {
		t.Fatal("oversized HTTP input accepted")
	}
}
