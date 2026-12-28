package community

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Access decisions use the resolved transport peer only. The request path
// never reads SQLite and checks expiry itself, even between cleanup runs.
type accessRule struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Reason  string `json:"reason"`
	Source  string `json:"source"`
	Actor   string `json:"actor"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	Hits    uint64 `json:"hits"`
}
type accessEdit struct {
	Site, Action, Kind, Address, Reason, Source, ID string
	Minutes                                         int
	Confirm                                         bool
}
type accessEntry struct {
	rule   accessRule
	prefix netip.Prefix
	hits   *atomic.Uint64
}
type accessView struct {
	site     string
	entries  []accessEntry
	byPrefix map[netip.Prefix]accessEntry
	bits     []int
}
type ipAccess struct {
	write sync.Mutex
	state atomic.Pointer[accessView]
}

const maxActiveRules = 2048
const expiredRetention = 30 * 24 * time.Hour

func accessPrefix(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil || p.Addr().Is4In6() || p.Bits() == 0 {
		return netip.Prefix{}, errors.New("请填写有效 IP 或 CIDR，不支持全网地址段")
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("网段应从网络地址开始，请核对 %s", p.Masked())
	}
	return p, nil
}
func (a *ipAccess) match(site, ip string) (accessEntry, bool) {
	state := a.state.Load()
	if state == nil || len(state.bits) == 0 || state.site != siteName(site) {
		return accessEntry{}, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return accessEntry{}, false
	}
	addr = addr.Unmap().WithZone("")
	now := time.Now().Unix()
	for _, bits := range state.bits {
		if bits > addr.BitLen() {
			continue
		}
		entry, ok := state.byPrefix[netip.PrefixFrom(addr, bits).Masked()]
		if ok && (entry.rule.Expires == 0 || entry.rule.Expires > now) {
			return entry, true
		}
	}
	return accessEntry{}, false
}

func (a *ipAccess) decide(site, ip string) (bool, bool) {
	entry, ok := a.match(site, ip)
	if !ok {
		return false, false
	}
	entry.hits.Add(1)
	return entry.rule.Kind == "deny", entry.rule.Kind == "allow"
}

func (s *server) initAccess() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS ip_access(
 id TEXT PRIMARY KEY, site TEXT NOT NULL, kind TEXT NOT NULL, address TEXT NOT NULL,
 reason TEXT NOT NULL, source TEXT NOT NULL, actor TEXT NOT NULL, created INTEGER NOT NULL,expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS access_site ON ip_access(site,created DESC)`)
	if err != nil {
		return err
	}
	return s.pruneAccess(time.Now())
}
func (s *server) pruneAccess(now time.Time) error {
	_, err := s.db.Exec("DELETE FROM ip_access WHERE expires>0 AND expires<=?", now.Add(-expiredRetention).Unix())
	return err
}

type accessReader interface {
	Query(string, ...any) (*sql.Rows, error)
}

func (a *ipAccess) read(db accessReader, site string) (*accessView, error) {
	rows, err := db.Query("SELECT id,kind,address,reason,source,actor,created,expires FROM ip_access WHERE site=? ORDER BY created DESC,rowid DESC", site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	old := a.state.Load()
	var entries []accessEntry
	for rows.Next() {
		var r accessRule
		if err = rows.Scan(&r.ID, &r.Kind, &r.Address, &r.Reason, &r.Source, &r.Actor, &r.Created, &r.Expires); err != nil {
			return nil, err
		}
		p, err := accessPrefix(r.Address)
		if err != nil {
			return nil, err
		}
		e := accessEntry{r, p, new(atomic.Uint64)}
		if old != nil {
			if prev := old.byPrefix[p]; prev.rule.ID == r.ID {
				e.hits = prev.hits
			}
		}
		entries = append(entries, e)
	}
	return indexAccess(site, entries), rows.Err()
}

func indexAccess(site string, entries []accessEntry) *accessView {
	view := &accessView{site: site, entries: entries, byPrefix: make(map[netip.Prefix]accessEntry, min(maxActiveRules, len(entries)))}
	used := [129]bool{}
	now := time.Now().Unix()
	for _, e := range entries {
		if e.rule.Expires != 0 && e.rule.Expires <= now {
			continue
		}
		// Entries are newest first, even if a clock adjustment revives an older rule.
		if _, newer := view.byPrefix[e.prefix]; newer {
			continue
		}
		view.byPrefix[e.prefix] = e
		used[e.prefix.Bits()] = true
	}
	for n := 128; n > 0; n-- {
		if used[n] {
			view.bits = append(view.bits, n)
		}
	}
	return view
}
func (s *server) activateAccess(site string) error {
	s.access.write.Lock()
	defer s.access.write.Unlock()
	v, err := s.access.read(s.db, siteName(site))
	if err == nil {
		s.access.state.Store(v)
	}
	return err
}

func (s *server) policySite(ctx context.Context) (string, error) {
	if p := s.App.Current(); p.Site != "" {
		if !s.localRouting {
			return "", errors.New("请先更新本机 Edge 以支持入口策略")
		}
		return siteName(p.Site), nil
	}
	if p := s.plan(ctx); p != nil && p.State == "active" && p.Observation != "nginx-log" {
		return siteName(p.Domain), nil
	}
	return "", errors.New("请先接入可控制请求的业务入口，仅读取日志不能执行入口策略")
}
func (s *server) listAccess(ctx context.Context, ip string) (any, error) {
	site, err := s.policySite(ctx)
	if err != nil {
		return nil, err
	}
	v := s.access.state.Load()
	if v == nil || v.site != site {
		return nil, errors.New("网站已变更，请刷新")
	}
	if ip != "" {
		if canonicalIP(ip) == "" {
			return nil, errors.New("来源 IP 无效")
		}
		e, _ := s.access.match(site, ip)
		return map[string]string{"site": site, "ip": ip, "kind": e.rule.Kind, "address": e.rule.Address}, nil
	}
	now := time.Now()
	out := []accessRule{}
	for _, e := range v.entries {
		r := e.rule
		if r.Expires != 0 && r.Expires <= now.Add(-expiredRetention).Unix() {
			continue
		}
		r.Hits = e.hits.Load()
		out = append(out, r)
	}
	return map[string]any{"site": site, "now": now.Unix(), "rules": out}, nil
}
func (s *server) editAccess(ctx context.Context, q accessEdit, actor string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	site, err := s.policySite(ctx)
	if err != nil {
		return nil, err
	}
	if !q.Confirm || q.Site != site {
		return nil, errors.New("请核对当前网站并确认变更")
	}
	s.access.write.Lock()
	defer s.access.write.Unlock()
	if q.Source == "trap-auto" && q.Action == "add" {
		return nil, errors.New("自动封禁仅可由蜜罐触发")
	}
	return s.applyAccess(ctx, site, q, actor)
}

// The independent access lock serializes manual and automatic decisions. Never
// wait for gateway shutdown under a lock needed by an in-flight HTTP request.
func (s *server) applyAccess(ctx context.Context, site string, q accessEdit, actor string) (any, error) {
	state := s.access.state.Load()
	if state == nil || state.site != site {
		return nil, errors.New("名单所属网站已变更，请刷新")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var added *accessEntry
	switch q.Action {
	case "remove":
		res, err := tx.Exec("DELETE FROM ip_access WHERE site=? AND id=?", site, q.ID)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, errors.New("记录已变更，请刷新")
		}
	case "add", "renew":
		if q.Action == "renew" {
			if err = tx.QueryRow("SELECT kind,address,source,reason FROM ip_access WHERE site=? AND id=?", site, q.ID).Scan(&q.Kind, &q.Address, &q.Source, &q.Reason); err != nil {
				return nil, errors.New("规则已移除，请刷新")
			}
		}
		if q.Action == "renew" && q.Source == "openxdr" {
			q.Source = "manual"
		}
		q.Reason = strings.TrimSpace(q.Reason)
		if q.Source == "" {
			q.Source = "manual"
		}
		switch q.Source {
		case "manual", "analysis", "trap", "secvec", "trap-auto":
		default:
			return nil, errors.New("未知操作来源")
		}
		if q.Kind != "deny" && q.Kind != "allow" || q.Minutes < 0 || q.Minutes > 525600 || utf8.RuneCountInString(q.Reason) > 120 {
			return nil, errors.New("请核对规则类型、有效期和备注")
		}
		prefix, err := accessPrefix(q.Address)
		if err != nil {
			return nil, err
		}
		q.Address = prefix.String()
		if prefix.Bits() == prefix.Addr().BitLen() {
			q.Address = prefix.Addr().String()
		}
		active := 0
		for _, e := range state.byPrefix {
			if q.Action == "renew" && e.rule.ID == q.ID || e.rule.Expires != 0 && e.rule.Expires <= now {
				continue
			}
			active++
			if e.prefix == prefix {
				return nil, fmt.Errorf("%s 已有生效规则，请在黑白名单中调整", q.Address)
			}
			if e.rule.Kind != q.Kind && prefix.Overlaps(e.prefix) {
				return nil, fmt.Errorf("与 %s 的生效规则冲突，请先解除相反规则", e.rule.Address)
			}
		}
		if active >= maxActiveRules {
			return nil, errors.New("生效中的规则已达 2048 条")
		}
		expires := int64(0)
		if q.Minutes > 0 {
			expires = now + int64(q.Minutes)*60
		}
		if q.Action == "renew" {
			if _, err = tx.Exec("DELETE FROM ip_access WHERE site=? AND id=?", site, q.ID); err != nil {
				return nil, err
			}
		}
		r := accessRule{ID: secret()[:24], Kind: q.Kind, Address: q.Address, Reason: q.Reason, Source: q.Source, Actor: actor, Created: now, Expires: expires}
		if err = insertAccess(tx, site, r); err != nil {
			return nil, err
		}
		added = &accessEntry{rule: r, prefix: prefix, hits: new(atomic.Uint64)}
	default:
		return nil, errors.New("不支持的名单操作")
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	remove := q.ID
	if q.Action == "add" {
		remove = ""
	}
	s.access.publish(state, remove, added)
	return true, nil
}

func insertAccess(tx *sql.Tx, site string, r accessRule) error {
	_, err := tx.Exec("INSERT INTO ip_access VALUES(?,?,?,?,?,?,?,?,?)", r.ID, site, r.Kind, r.Address, r.Reason, r.Source, r.Actor, r.Created, r.Expires)
	return err
}

func (a *ipAccess) publish(state *accessView, remove string, added *accessEntry) {
	// The write lock protects this snapshot. Do not query and decode the
	// entire 30-day history from SQLite for each new automatic ban.
	entries := make([]accessEntry, 0, len(state.entries)+1)
	if added != nil {
		entries = append(entries, *added)
	}
	for _, e := range state.entries {
		if e.rule.ID == remove {
			continue
		}
		entries = append(entries, e)
	}
	a.state.Store(indexAccess(state.site, entries))
}

func (s *server) maintainLocal(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			s.mu.Lock()
			if err := s.pruneAccess(now); err == nil {
				if v := s.access.state.Load(); v != nil {
					_ = s.activateAccess(v.site)
				}
			}
			if s.executor != nil {
				_ = s.pruneActions(now)
			}
			_ = s.decoys.trim(now)
			s.mu.Unlock()
		}
	}
}
