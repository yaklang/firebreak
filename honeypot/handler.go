// Package honeypot serves static isolated decoys. It never forwards requests,
// accepts credentials, executes received documents or initiates connections.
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

type handler struct {
	key  [32]byte
	sink contracts.EventSink
}

func New(sink contracts.EventSink) (http.Handler, error) {
	h := &handler{sink: sink}
	if _, err := rand.Read(h.key[:]); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	e := h.Isolate(w, r.Method, ip, "docs")
	if h.sink != nil {
		h.sink.TryRecord(e)
	}
}

// Isolate returns the anonymous journal entry to the embedding console.
// Accept only static built-ins. Never interpolate request metadata in a reply.
func (h *handler) Isolate(w http.ResponseWriter, method, ip, kind string) contracts.Event {
	now := time.Now().UTC()
	mac := hmac.New(sha256.New, h.key[:])
	mac.Write([]byte(now.Format("2006-01-02") + "|" + ip))
	event := contracts.Event{ID: uuid.NewString(), Time: now, Kind: "honeypot",
		Result:  contracts.DetectionResult{Action: "isolated", Evidence: contracts.Evidence{Coverage: "decoy"}},
		Session: &contracts.HoneypotSession{ID: hex.EncodeToString(mac.Sum(nil)[:12])}}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if method != http.MethodGet && method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
	} else if method == http.MethodGet {
		response := `{"service":"documentation","status":"maintenance"}`
		switch kind {
		case "api":
			response = `{"openapi":"3.0.3","info":{"title":"Service API","version":"1.0"},"paths":{}}`
		case "health":
			response = `{"status":"UP","components":{"storage":{"status":"UP"},"queue":{"status":"UP"}}}`
		}
		_, _ = w.Write([]byte(response))
	}
	return event
}
