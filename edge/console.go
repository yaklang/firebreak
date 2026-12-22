package edge

import (
	"context"
	"errors"
	"net/http"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/engine"
)

// Console is an optional in-process application. It owns authentication for
// its routes. The runtime enforces loopback and same-origin checks first.
// Mount is called after restoring state, before accepting business traffic.
type Console interface {
	http.Handler
	Mount(context.Context, LocalContext) (handler http.Handler, close func(), err error)
}

type LocalContext struct {
	App                             *App
	Engine                          *engine.Engine
	Directory, Business, Management string
	Token                           string
	API                             http.Handler
}

func (a *App) Recent() ([]contracts.Event, error) { return a.store.recent() }

// Detach retires a site without deleting the journal or allowing stale clients
// to recreate the previous site. Revisions survive a restart with no site.
func (a *App) Detach(revision int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("已关闭")
	}
	if a.active.Load() == nil || a.Current().Revision != revision {
		return ErrConflict
	}
	if err := a.store.save(contracts.Policy{Revision: revision + 1}); err != nil {
		return err
	}
	a.detached.Store(revision + 1)
	a.active.Swap(nil).Close()
	return nil
}
