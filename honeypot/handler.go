// Package honeypot serves a static, isolated local decoy. It never forwards,
// issues a challenge, accepts credentials or executes a submitted document.
package honeypot

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
)

func New(sink contracts.EventSink) (http.Handler, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		now := time.Now().UTC()
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte(now.Format("2006-01-02") + "|" + ip))
		if sink != nil {
			sink.TryRecord(contracts.Event{ID: uuid.NewString(), Time: now, Kind: "honeypot",
				Result:  contracts.DetectionResult{Action: "isolated", Evidence: contracts.Evidence{Coverage: "decoy"}},
				Session: &contracts.HoneypotSession{ID: hex.EncodeToString(mac.Sum(nil)[:12])}})
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"service":"documentation","status":"maintenance"}`))
		}
	}), nil
}
