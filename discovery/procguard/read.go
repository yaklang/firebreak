// Package procguard serializes Darwin process queries that share native bindings.
package procguard

import (
	"context"
	"runtime"
	"sync"
)

var darwinBindings sync.Mutex

// Read protects the entire native call: gopsutil v4.25.2 re-registers shared
// function pointers for Exe, Cwd, Times and MemoryInfo on every Darwin query.
func Read[T any](ctx context.Context, query func(context.Context) (T, error)) (T, error) {
	if runtime.GOOS == "darwin" {
		darwinBindings.Lock()
		defer darwinBindings.Unlock()
	}
	return query(ctx)
}
