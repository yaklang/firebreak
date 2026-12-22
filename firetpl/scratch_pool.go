package firetpl

import (
	"errors"
	"runtime"
	"sync/atomic"

	"github.com/yaklang/minirehs"
)

// ScratchPool manages a bounded pool of minirehs.Scratch handles and deterministically
// calls Scratch.Close() on overflow or database shutdown so BackendMVS worker goroutines
// and scratch buffers are never orphaned across Go GC cycles or policy reloads.
type ScratchPool struct {
	db     minirehs.Database
	ch     chan minirehs.Scratch
	closed atomic.Bool
}

// NewScratchPool creates a bounded ScratchPool sized to logical CPUs (2..8).
func NewScratchPool(db minirehs.Database) *ScratchPool {
	if db == nil {
		return nil
	}
	capSize := runtime.GOMAXPROCS(0) * 2
	if capSize < 2 {
		capSize = 2
	} else if capSize > 8 {
		capSize = 8
	}
	return &ScratchPool{
		db: db,
		ch: make(chan minirehs.Scratch, capSize),
	}
}

// Get acquires a reusable Scratch or allocates a fresh one from the underlying Database.
func (p *ScratchPool) Get() (minirehs.Scratch, error) {
	if p == nil || p.db == nil || p.closed.Load() {
		return nil, errors.New("minirehs scratch pool is closed")
	}
	select {
	case sc := <-p.ch:
		if p.closed.Load() {
			if sc != nil {
				_ = sc.Close()
			}
			return nil, errors.New("minirehs scratch pool is closed")
		}
		if sc != nil {
			return sc, nil
		}
	default:
	}
	return p.db.NewScratch()
}

// Put returns a Scratch to the bounded channel, or closes it immediately if full or closed.
func (p *ScratchPool) Put(sc minirehs.Scratch) {
	if sc == nil {
		return
	}
	if p == nil || p.closed.Load() {
		_ = sc.Close()
		return
	}
	select {
	case p.ch <- sc:
		if p.closed.Load() {
			p.drain()
		}
	default:
		_ = sc.Close()
	}
}

// Close marks the pool closed and closes every pooled Scratch handle.
func (p *ScratchPool) Close() {
	if p == nil {
		return
	}
	p.closed.Store(true)
	p.drain()
}

func (p *ScratchPool) drain() {
	for {
		select {
		case sc := <-p.ch:
			if sc != nil {
				_ = sc.Close()
			}
		default:
			return
		}
	}
}
