// Package edge assembles the standalone Edge. No listener or network client
// starts when this package is imported or a database is opened.
package edge

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/gateway"
	"github.com/yaklang/firebreak/policy"
)

type App struct {
	store     *store
	inspector *engine.Engine
	matched   atomic.Uint64
	detached  atomic.Int64
	mu        sync.Mutex
	active    atomic.Pointer[gateway.Gateway]
	closed    bool
	since     time.Time
	patrol    patrol
}

func Open(directory string) (*App, error) {
	return OpenWithEngine(directory, nil)
}

// OpenWithEngine connects a standalone console to the same inspector that
// serves its site, including the packet tap and custom policy changes.
// The app owns the match sink. A nil inspector uses one engine per gateway.
func OpenWithEngine(directory string, inspector *engine.Engine) (*App, error) {
	s, err := openStore(directory)
	if err != nil {
		return nil, err
	}
	a := &App{store: s, since: time.Now().UTC(), inspector: inspector}
	if inspector != nil {
		inspector.SetMatchSink(func(m policy.Match) {
			a.matched.Add(1)
			event := gateway.MatchEvent(m, m.Mode == "observe")
			// Correlate a semantic digest with the optional local packet sink.
			if m.SecVec != nil && m.ID != "" {
				event.ID = m.ID
			}
			s.TryRecord(event)
			s.ObserveMatch(m, event)
		})
	}
	c, err := s.load()
	if c.Site == "" {
		a.detached.Store(c.Revision)
	}
	if err == nil && c.Site != "" {
		var g *gateway.Gateway
		g, err = gateway.NewWithEngine(c, s, inspector)
		if err == nil {
			a.active.Store(g)
		}
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return a, nil
}
func (a *App) Current() contracts.Policy {
	if g := a.active.Load(); g != nil {
		return g.Current()
	}
	return contracts.Policy{Revision: a.detached.Load()}
}
func (a *App) Apply(c contracts.Policy) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("已关闭")
	}
	if a.Current().Revision != c.Revision {
		return ErrConflict
	}
	c.Revision++
	g, err := gateway.NewWithEngine(c, a.store, a.inspector)
	if err != nil {
		return err
	}
	if err = a.store.save(g.Current()); err != nil {
		g.Close()
		return err
	}
	if old := a.active.Swap(g); old != nil {
		old.Close()
	}
	a.store.TryRecord(contracts.Event{ID: uuid.NewString(), Time: time.Now().UTC(), Kind: "config", Result: contracts.DetectionResult{Action: c.Mode, Evidence: contracts.Evidence{Coverage: "config"}}})
	return nil
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g := a.active.Load()
	if g == nil {
		http.Error(w, "Site not configured", http.StatusServiceUnavailable)
		return
	}
	g.ServeHTTP(w, r)
}
func (a *App) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	if g := a.active.Swap(nil); g != nil {
		g.Close()
	}
	return a.store.close()
}

type Status struct {
	Started         time.Time              `json:"started"`
	Policy          contracts.Policy       `json:"policy"`
	Stats           gateway.Stats          `json:"stats"`
	Queue           int                    `json:"queue"`
	Dropped         uint64                 `json:"dropped"`
	Stored          uint64                 `json:"stored"`
	LastWriteMicros int64                  `json:"lastWriteMicros"`
	Patrol          PatrolStatus           `json:"patrol"`
	Capabilities    []contracts.Capability `json:"capabilities"`
}

func (a *App) Status() Status {
	s := Status{Started: a.since, Queue: len(a.store.events), Dropped: a.store.dropped.Load(), Stored: a.store.writes.Load(), LastWriteMicros: a.store.lastWriteMicros.Load(), Patrol: a.patrol.snapshot()}
	if g := a.active.Load(); g != nil {
		s.Policy = g.Current()
		s.Stats = g.Stats()
	}
	if s.Policy.Site == "" {
		s.Policy.Revision = a.detached.Load()
	}
	s.Stats.Hits += a.matched.Load()
	s.Capabilities = []contracts.Capability{{Name: "waf", Enabled: s.Policy.Mode == contracts.WAF}, {Name: "honeypot", Enabled: s.Policy.Mode == contracts.Honeypot || s.Policy.DecoyPath != ""}, {Name: "secvec", Enabled: s.Policy.Mode == contracts.WAF}, {Name: "patrol", Enabled: s.Patrol.Enabled}}
	return s
}
