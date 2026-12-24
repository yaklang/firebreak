package admission

import (
	"bufio"
	"net"
	"net/http"

	"github.com/yaklang/firebreak/internal/netguard"
)

// Preserve streaming and WebSocket upgrade support while observing HTTP status.
type trafficWriter struct {
	http.ResponseWriter
	status          int
	blocked         bool
	matched         bool
	reportedHit     bool
	reportedBlocked bool
	guard           *netguard.Guard
	releaseStream   func()
}

func (w *trafficWriter) FirebreakMatched()     { w.matched = true }
func (w *trafficWriter) FirebreakReportedHit() { w.reportedHit = true; w.matched = true }
func (w *trafficWriter) FirebreakReportedBlock() {
	w.reportedBlocked = true
	w.reportedHit = true
	w.blocked = true
	w.matched = true
}
func (w *trafficWriter) FirebreakDecision(string, string) { w.blocked = true; w.matched = true }
func (w *trafficWriter) Unwrap() http.ResponseWriter      { return w.ResponseWriter }
func (w *trafficWriter) WriteHeader(code int) {
	if (code >= 200 || code == 101) && w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *trafficWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(data)
}
func (w *trafficWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *trafficWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		if w.status == 0 {
			w.status = 101
		}
		release := w.releaseStream
		w.releaseStream = nil
		if w.guard != nil {
			conn = w.guard.WrapTunnelConn(conn, nil, release)
		} else if release != nil {
			conn = (&netguard.Guard{}).WrapTunnelConn(conn, nil, release)
		}
	}
	return conn, rw, err
}

// The local dashboard only consumes counters from the single active site.
type Counters struct {
	ID, PlanState, Observation string
	Requests, Blocked          uint64
}

func (m *Manager) Traffic() []Counters {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.plans {
		if r.Plan.State == "active" {
			return []Counters{{ID: r.Plan.ID, PlanState: r.Plan.State, Observation: r.Plan.Observation, Requests: r.requests.Load(), Blocked: r.blocked.Load()}}
		}
	}
	return nil
}
