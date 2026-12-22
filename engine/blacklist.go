package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

const denyCache = "http-blacklist.json"

func loadBlacklist(dir string) (*p.BlacklistPolicy, error) {
	if dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, denyCache))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b p.BlacklistPolicy
	if err = json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

type denyHour struct {
	hour   int64
	counts map[string]p.BlacklistStat
}
type denyActivity struct {
	mu    sync.Mutex
	hours [24]denyHour
}

func (a *denyActivity) add(id string, now time.Time, observe bool) {
	h := now.Unix() / 3600
	a.mu.Lock()
	defer a.mu.Unlock()
	v := &a.hours[h%24]
	if v.hour != h {
		*v = denyHour{h, map[string]p.BlacklistStat{}}
	}
	stat, exists := v.counts[id]
	if !exists && len(v.counts) >= 2*p.MaxBlacklistEntries {
		return
	}
	if observe {
		stat.Observed++
	} else {
		stat.Blocked++
	}
	if stat.LastAt.Before(now) {
		stat.LastAt = now
	}
	v.counts[id] = stat
}
func (a *denyActivity) totals(b *p.BlacklistPolicy) map[string]p.BlacklistStat {
	if b == nil || len(b.Rules) == 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().Unix() / 3600
	out := map[string]p.BlacklistStat{}
	for _, r := range b.Rules {
		for _, hr := range a.hours {
			if hr.hour <= now-24 || hr.hour > now {
				continue
			}
			v, ok := hr.counts[r.ID]
			if !ok {
				continue
			}
			st := out[r.ID]
			st.Blocked += v.Blocked
			st.Observed += v.Observed
			if v.LastAt.After(st.LastAt) {
				st.LastAt = v.LastAt
			}
			out[r.ID] = st
		}
	}
	return out
}

// The gateway uses a single snapshot for both decisions, including while publishing.
func (e *Engine) MatchAccess(ip, host, method, path string, now time.Time) (bool, p.WhitelistScope, string) {
	if e == nil {
		return false, "", ""
	}
	s := e.snapshot.Load()
	if s == nil {
		return false, "", ""
	}
	hit, scope, _ := s.whitelist.Match(ip, host, method, path)
	if hit && scope == p.WhitelistScopeFullStack {
		return hit, scope, ""
	}
	return hit, scope, s.blacklist.Match(ip, host, now)
}
func (e *Engine) RecordBlacklist(id string, observe bool, now time.Time) {
	if e != nil && id != "" {
		e.denyActivity.add(id, now, observe)
	}
}
