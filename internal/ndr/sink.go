package ndr

import (
	"context"
	"errors"
	"sync"

	"github.com/yaklang/shark/suricata"

	"github.com/yaklang/firebreak/internal/ndr/ingest"
	"github.com/yaklang/firebreak/internal/ndr/model"
)

// RegisterSource mounts an ingest.Source into the manager's unified data-source
// registry and optionally starts it immediately.
func (m *Manager) RegisterSource(ctx context.Context, src ingest.Source, autoStart bool) error {
	if src == nil {
		return errors.New("nil ingest source")
	}
	if m.sources == nil {
		m.sources = ingest.NewRegistry()
	}
	m.sources.RegisterSource(src)
	if autoStart {
		if err := src.Start(ctx, m); err != nil {
			m.sources.UnregisterSource(src.ID())
			return err
		}
	}
	return nil
}

// SourceRegistry exposes the thread-safe data-source registry so future
// external sources (VXLAN UDP, HTTP mirror, NetFlow, Remote Agent) can be
// mounted without touching Manager internals.
func (m *Manager) SourceRegistry() *ingest.Registry {
	return m.sources
}

// OpenPacketSession implements ingest.Sink. It resolves the Suricata engine
// for the session: the shared live engine for the live source, the caller's
// override engine for offline replay jobs, or a fresh isolated engine for
// external packet sources.
func (m *Manager) OpenPacketSession(ctx context.Context, opts ingest.PacketSessionOptions) (ingest.PacketSession, error) {
	if opts.SourceID == "" {
		opts.SourceID = model.LiveSourceID
	}
	var ownedEngine *suricata.Engine
	if opts.EnableSuricata && opts.SuricataEngine == nil {
		if opts.SourceID == model.LiveSourceID {
			m.liveMu.Lock()
			eng := m.liveEngine
			m.liveMu.Unlock()
			if eng == nil {
				return nil, errors.New("Suricata 引擎尚未就绪")
			}
			opts.SuricataEngine = eng
		} else {
			sourceID := opts.SourceID
			eng, err := m.rulesets.NewIsolatedEngine(suricata.WithOnAlert(func(a *suricata.Alert) {
				m.handleSuricataAlert(sourceID, a)
			}))
			if err != nil {
				return nil, err
			}
			ownedEngine = eng
			opts.SuricataEngine = eng
		}
	}
	session, err := ingest.NewPacketSession(ctx, m, opts)
	if err != nil {
		if ownedEngine != nil {
			_ = ownedEngine.Close()
		}
		return nil, err
	}
	if ownedEngine != nil {
		return &ownedEngineSession{PacketSession: session, engine: ownedEngine}, nil
	}
	return session, nil
}

type ownedEngineSession struct {
	ingest.PacketSession
	engine    *suricata.Engine
	closeOnce sync.Once
	closeErr  error
}

func (s *ownedEngineSession) Close() error {
	s.closeOnce.Do(func() {
		var errs []error
		if s.PacketSession != nil {
			errs = append(errs, s.PacketSession.Close())
		}
		if s.engine != nil {
			errs = append(errs, s.engine.Close())
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

var _ ingest.Sink = (*Manager)(nil)
