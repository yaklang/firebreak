package engine

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

type exceptionContextKey struct{}

func (e *Engine) Exceptions() *p.ExceptionPolicy {
	if e != nil {
		if s := e.snapshot.Load(); s != nil {
			return s.policy.Exceptions
		}
	}
	return nil
}

func (e *Engine) excepted(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	return r.Context().Value(exceptionContextKey{}) == true || e.Exceptions().Matches(r.Host, r.Method, r.URL.EscapedPath())
}

type exceptionHour struct {
	hour   int64
	counts map[string]uint64
}
type exceptionActivity struct {
	mu    sync.Mutex
	hours [24]exceptionHour
}

func (a *exceptionActivity) add(host string) {
	h := time.Now().Unix() / 3600
	a.mu.Lock()
	defer a.mu.Unlock()
	v := &a.hours[h%24]
	if v.hour != h {
		v.hour = h
		v.counts = make(map[string]uint64)
	}
	host = p.CanonicalHost(host)
	if v.counts[host] != 0 || len(v.counts) < 128 {
		v.counts[host]++
	}
}
func (a *exceptionActivity) totals() map[string]uint64 {
	h := time.Now().Unix() / 3600
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]uint64{}
	for _, v := range a.hours {
		if v.hour > h-24 && v.hour <= h {
			for k, n := range v.counts {
				out[k] += n
			}
		}
	}
	return out
}

func loadExceptions(dir string) (*p.ExceptionPolicy, error) {
	if dir == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "http-exceptions.json"))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v p.ExceptionPolicy
	if err = json.Unmarshal(b, &v); err == nil {
		err = v.Validate()
	}
	return &v, err
}

// Only policy configuration is cached. No request or telemetry is written here.
func persistExceptions(dir string, v *p.ExceptionPolicy) error {
	if dir == "" || v == nil {
		return nil
	}
	return persistConfig(dir, "http-exceptions.json", v)
}

func persistConfig(dir, name string, v any) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
