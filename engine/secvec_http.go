package engine

import (
	"errors"
	"sync/atomic"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

// Counters cover the supplementary HTTP pass, not all site requests. Under
// load prioritize Core-eligible records over the background observation sample.
type secvecHTTPMonitor struct {
	nextSample                                atomic.Int64
	evaluated, alerts, review                 atomic.Uint64
	incomplete, wouldBlock, skipped, failures atomic.Uint64
}

func (m *secvecHTTPMonitor) observe(raw []byte, state p.SecVecCapture, retain, pressure bool) *p.SecVecHTTP {
	if !p.SecVecHTTPEnabled {
		return nil
	}
	if pressure || len(raw) == 0 || len(raw) > p.SecVecMaxPacket {
		m.skipped.Add(1)
		return nil
	}
	if !retain {
		now := time.Now().UnixMilli()
		prev := m.nextSample.Load()
		if now < prev || !m.nextSample.CompareAndSwap(prev, now+25) {
			m.skipped.Add(1)
			return nil
		}
	}
	obs, s, err := p.InspectSecVecHTTP(raw, state, retain)
	if err != nil {
		if errors.Is(err, p.ErrSecVecBusy) {
			m.skipped.Add(1)
		} else {
			m.failures.Add(1)
		}
		return nil
	}
	m.evaluated.Add(s.Evaluated)
	m.alerts.Add(s.Alerts)
	m.review.Add(s.Review)
	m.incomplete.Add(s.Incomplete)
	m.wouldBlock.Add(s.WouldBlock)
	return obs
}

func (m *secvecHTTPMonitor) stats() *p.SecVecHTTPStats {
	if !p.SecVecHTTPEnabled {
		return nil
	}
	return &p.SecVecHTTPStats{
		Evaluated: m.evaluated.Load(), Alerts: m.alerts.Load(), Review: m.review.Load(),
		Incomplete: m.incomplete.Load(), WouldBlock: m.wouldBlock.Load(),
		Skipped: m.skipped.Load(), Errors: m.failures.Load(),
	}
}
