package community

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/firebreak/contracts"
	gateway "github.com/yaklang/firebreak/internal/admission"
	hp "github.com/yaklang/firebreak/internal/honeypot"
)

// Deployment settings are kept separate from the portable ZIP. Each mount
// owns its signing context so unmounting retires only that package's tokens.
type packageBinding struct {
	Updated    int64           `json:"updated,omitempty"`
	HeaderName string          `json:"headerName,omitempty"`
	Scope      string          `json:"scope,omitempty"`
	Hash       string          `json:"hash"`
	Inject     bool            `json:"inject"`
	Mode       string          `json:"mode"`
	Disabled   []string        `json:"disabled,omitempty"`
	Custom     []hp.DecoyRoute `json:"custom,omitempty"`
}
type packageRuntime struct {
	mu       sync.RWMutex
	closed   bool
	entry    hp.Entry
	registry *hp.Registry
	view     *hp.View
	pkg      trapPackage
	routes   []hp.DecoyRoute
	issued   sync.Mutex
	entries  map[string]issuedEntry
}
type issuedEntry struct {
	At   int64  `json:"at"`
	Via  string `json:"via"`
	Path string `json:"path"`
}

func (m mount) reserved() []string {
	if m.Path == "/*" {
		return nil
	}
	out := []string{m.Path}
	if m.live != nil {
		for _, decoy := range m.live.routes {
			out = append(out, decoy.Path)
		}
	}
	return out
}
func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
func (m mount) conflict(all []mount) error {
	var occupied []string
	for _, v := range all {
		occupied = append(occupied, v.reserved()...)
	}
	for _, p := range m.reserved() {
		for _, o := range occupied {
			if overlaps(p, o) {
				return fmt.Errorf("路径 %s 与 %s 重叠，请先核对挂载", p, o)
			}
		}
		occupied = append(occupied, p)
	}
	return nil
}
func (m mount) verifyVacancies(ctx context.Context, c contracts.Policy, p *gateway.Plan) error {
	if m.Bundle == nil {
		return checkVacancy(ctx, c, p, m.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, v := range m.reserved() {
		if err := probeVacancy(ctx, c, p, v); err != nil {
			return fmt.Errorf("%s · %w", v, err)
		}
	}
	return nil
}
func (d *managedDecoys) prepare(plan, site string, m *mount, standalone bool) error {
	p, ok := d.packageByID(m.Kind)
	o := m.Bundle
	if !ok || o == nil || o.Hash != p.Bundle.Hash || m.Path != p.Bundle.Router.BasePath {
		return errors.New("蜜罐包、版本或路由前缀不一致，请刷新")
	}
	if o.Mode == "" {
		o.Mode = p.Bundle.Entry.Mode
	}
	entry := p.Bundle.Entry
	entry.Mode = o.Mode
	if entry.Mode == "header" {
		if o.HeaderName != "" {
			entry.HeaderName = o.HeaderName
		}
		if entry.HeaderName == "" {
			entry.HeaderName = "X-Gateway-Diag"
		}
	} else {
		entry.HeaderName = ""
	}
	if o.Scope != "" {
		entry.PathScope = o.Scope
	}
	if len(entry.PathScope) > 256 || (entry.PathScope != "/" && path.Clean(entry.PathScope) != strings.TrimSuffix(entry.PathScope, "/")) {
		return errors.New("请核对响应入口的路径范围")
	}
	pkg, err := p.pkg.WithLocalEntry(entry)
	if err != nil {
		return err
	}
	cfg := &hp.BindingConfig{EntryEnabled: &o.Inject, EntryMode: o.Mode, DisabledDecoys: o.Disabled, CustomDecoys: o.Custom}
	b := hp.BindingFromMeta(pkg.Meta.ID, pkg.Hash, pkg.Meta)
	b.Config = cfg
	b.Decoys = slices.Clone(p.Bundle.Decoys)
	if issues := b.Validate(); len(issues) > 0 {
		return issues[0]
	}
	routes := hp.ActiveDecoys(b)
	if len(routes) == 0 && !o.Inject {
		return errors.New("请至少启用一种入口或直接访问路径")
	}
	if len(routes) > 24 {
		return errors.New("单包最多启用 24 条诱饵路径")
	}
	if o.Inject && !standalone && !d.responses && strings.HasPrefix(plan, "manual:") {
		return errors.New("请更新本机 Edge 以支持响应入口")
	}
	for _, v := range routes {
		if v.Match == "prefix" && !standalone {
			return errors.New("网站模式的公开路径请使用精确匹配，避免接管业务目录")
		}
	}
	live := &packageRuntime{entry: entry, pkg: p, routes: routes, entries: map[string]issuedEntry{}}
	m.live = live
	if _, ok := d.trustedCode(p); !ok {
		return errors.New("Yak 脚本未获本机信任")
	}
	for _, v := range m.reserved() {
		if len(v) > 128 || v == "/" || path.Clean(v) != v || !hp.ValidSitePath(v) || strings.ContainsAny(v, "%?#\\") {
			return fmt.Errorf("请核对隔离路径 %q", v)
		}
	}
	signer, err := hp.NewSigner([]byte(secret()))
	if err != nil {
		return err
	}
	reg, err := hp.NewRegistry("community", signer, min(hp.DefaultMaxSessions, p.Bundle.Router.Token.MaxSessions))
	if err != nil {
		return err
	}
	live.registry = reg
	if _, err = reg.Load(pkg); err == nil {
		live.view, err = reg.ViewStrict([]hp.Binding{b})
	}
	if err != nil {
		reg.Close()
		return err
	}
	live.view = live.view.ForSite(plan, site)
	reg.SetEventSink(func(e hp.CaptureEvent) {
		if e.Kind != "token_issued" {
			return
		}
		via := o.Mode
		if e.Fields["entry_only"] == "true" {
			via = "decoy"
		}
		live.issued.Lock()
		defer live.issued.Unlock()
		if len(live.entries) >= hp.DefaultMaxSessions {
			for key := range live.entries {
				delete(live.entries, key)
				break
			}
		}
		live.entries[e.SessionID] = issuedEntry{e.At.UnixMilli(), via, safeTrail(e.Path)}
	})
	return nil
}
func (l *packageRuntime) close() {
	if l == nil || l.registry == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		_ = l.registry.Close()
	}
}
func (d *managedDecoys) releaseRemoved(current, previous *routeSet) {
	if previous == nil {
		return
	}
	for _, old := range previous.mounts {
		if old.live != nil && (current == nil || !slices.ContainsFunc(current.mounts, func(m mount) bool { return m.live == old.live })) {
			old.live.close()
		}
	}
}
func (d *managedDecoys) restorePackages() error {
	r := d.route.Load()
	for i := range r.mounts {
		m := &r.mounts[i]
		if !strings.HasPrefix(m.Kind, packagePrefix) {
			continue
		}
		var raw []byte
		if err := d.db.QueryRow("SELECT options FROM trap_bindings WHERE path=?", m.Path).Scan(&raw); err != nil {
			d.releaseRemoved(nil, r)
			return err
		}
		if err := json.Unmarshal(raw, &m.Bundle); err != nil {
			d.releaseRemoved(nil, r)
			return err
		}
		if err := d.prepare(r.plan, r.site, m, true); err != nil {
			// Keep reserved paths isolated while allowing the owner to repair or remove a broken mount.
			m.Fault = err.Error()
		}
	}
	return nil
}
func (s *server) mountPackage(ctx context.Context, q mountEdit, c contracts.Policy, p *gateway.Plan, key, site string, all, ms []mount) (any, error) {
	m := mount{Path: q.Path, Kind: q.Kind, Created: time.Now().UnixMilli(), Auto: q.Auto, Bundle: q.Bundle}
	index := -1
	if q.Action == "configure" {
		index = slices.IndexFunc(ms, func(v mount) bool {
			return v.Kind == m.Kind && v.Path == m.Path && v.Created == q.Created && v.Bundle != nil && v.Bundle.Updated == q.Updated && v.Auto.equal(q.Previous)
		})
		if index < 0 {
			return nil, errors.New("部署或封禁设置已变更，请刷新后再操作")
		}
		m.Created = q.Created
		all = slices.DeleteFunc(slices.Clone(all), func(v mount) bool { return v.Path == m.Path })
	}
	m.Bundle.Updated = max(time.Now().UnixMilli(), q.Updated+1)
	if err := s.decoys.prepare(key, site, &m, p == nil && c.Mode == contracts.Honeypot); err != nil {
		return nil, err
	}
	saved := false
	defer func() {
		if !saved {
			m.live.close()
		}
	}()
	if err := m.conflict(all); err != nil {
		return nil, err
	}
	if err := m.verifyVacancies(ctx, c, p); err != nil {
		return nil, err
	}
	ms = slices.Clone(ms)
	if index >= 0 {
		ms[index] = m
	} else {
		ms = append(ms, m)
	}
	if err := s.decoys.save(ctx, key, site, ms); err != nil {
		return nil, err
	}
	saved = true
	return true, nil
}
func (m mount) wants(path string) bool {
	if m.Fault != "" || m.live == nil || !m.Bundle.Inject {
		return false
	}
	entry := m.live.entry
	if path != entry.PathScope && (entry.Match != "prefix" || !strings.HasPrefix(path, entry.PathScope)) {
		return false
	}
	for _, ex := range entry.ExcludePaths {
		if strings.HasPrefix(path, ex) {
			return false
		}
	}
	return true
}
func (d *managedDecoys) wantsEntry(plan, path string) bool {
	for _, m := range d.paths(plan) {
		if m.wants(path) {
			return true
		}
	}
	return false
}
func (d *managedDecoys) inject(plan, ip string, res *http.Response) {
	if res == nil || res.Request == nil || canonicalIP(ip) == "" || res.Request.Method != "GET" {
		return
	}
	for _, m := range d.paths(plan) {
		if !m.wants(res.Request.URL.Path) {
			continue
		}
		l := m.live
		// Strip all client-supplied forwarding data and private metadata. Do not
		// change the request retained by the proxy or response inspector.
		copy := *res
		copy.Request = isolatedRequest(res.Request, ip, nil)
		l.mu.RLock()
		if !l.closed {
			_, _ = l.view.Inject(&copy)
		}
		l.mu.RUnlock()
		copy.Request = res.Request
		*res = copy
	}
}
