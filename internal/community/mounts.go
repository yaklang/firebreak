package community

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/yaklang/firebreak/contracts"
	local "github.com/yaklang/firebreak/gateway"
	gateway "github.com/yaklang/firebreak/internal/admission"
)

const maxDecoys = 3

type mount struct {
	Path    string          `json:"path"`
	Kind    string          `json:"kind"`
	Created int64           `json:"created,omitempty"`
	Bundle  *packageBinding `json:"bundle,omitempty"`
	Fault   string          `json:"fault,omitempty"`
	live    *packageRuntime
	Auto    *trapPolicy `json:"auto,omitempty"`
}
type routeSet struct {
	plan, site string
	mounts     []mount
	base       mount // independent site or legacy single path, if it has a policy
}
type mountEdit struct {
	Site, PlanID, Action, Kind, Path string
	Revision, Created, Updated       int64
	ScriptRevision                   int
	Auto, Previous                   *trapPolicy
	Bundle                           *packageBinding
	Confirm                          bool
}

func manualKey(c contracts.Policy) string { return "manual:" + c.Site }
func (d *managedDecoys) paths(key string) []mount {
	if r := d.route.Load(); r != nil && r.plan == key {
		return r.mounts
	}
	return nil
}
func (d *managedDecoys) baseMount(c contracts.Policy) mount {
	path := c.DecoyPath
	if c.Mode == contracts.Honeypot {
		path = "/*"
	}
	if r := d.route.Load(); r != nil && r.plan == manualKey(c) && r.base.Path == path && path != "" {
		return r.base
	}
	return mount{Path: path, Kind: "docs"}
}
func (d *managedDecoys) list(c contracts.Policy, p *gateway.Plan) []mount {
	if p != nil {
		if p.State == "active" && p.Observation != "nginx-log" {
			return d.paths(p.ID)
		}
		return nil
	}
	if c.Site == "" {
		return nil
	}
	out := []mount{}
	if base := d.baseMount(c); base.Path != "" {
		out = append(out, base)
	}
	return append(out, d.paths(manualKey(c))...)
}
func (d *managedDecoys) current(p *gateway.Plan) string {
	if v := d.list(contracts.Policy{}, p); len(v) > 0 {
		return v[0].Path
	}
	return ""
}

func (d *managedDecoys) restore() error {
	if _, err := d.db.Exec(`CREATE TABLE IF NOT EXISTS local_mounts(plan TEXT,site TEXT,path TEXT UNIQUE,kind TEXT,created INTEGER);
 CREATE TABLE IF NOT EXISTS trap_actions(plan TEXT,site TEXT,path TEXT PRIMARY KEY,settings BLOB,base INTEGER);
 INSERT OR IGNORE INTO local_mounts SELECT plan,'',path,'docs',0 FROM reserved_path;`); err != nil {
		return err
	}
	rows, err := d.db.Query("SELECT plan,site,path,kind,created FROM local_mounts ORDER BY rowid")
	if err != nil {
		return err
	}
	defer rows.Close()
	var v routeSet
	for rows.Next() {
		var m mount
		if err = rows.Scan(&v.plan, &v.site, &m.Path, &m.Kind, &m.Created); err != nil {
			return err
		}
		v.mounts = append(v.mounts, m)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(v.mounts) > maxDecoys {
		return errors.New("本机蜜罐挂载超出限制")
	}
	actions, err := d.db.Query("SELECT plan,site,path,settings,base FROM trap_actions")
	if err != nil {
		return err
	}
	defer actions.Close()
	for actions.Next() {
		var plan, site, path string
		var raw []byte
		var base bool
		if err = actions.Scan(&plan, &site, &path, &raw, &base); err != nil {
			return err
		}
		var rule trapPolicy
		if err = json.Unmarshal(raw, &rule); err != nil {
			return err
		}
		if err = rule.validate(); err != nil {
			return err
		}
		if v.plan != "" && (v.plan != plan || v.site != site) {
			return errors.New("蜜罐策略与站点不匹配")
		}
		v.plan, v.site = plan, site
		if base {
			v.base = mount{Path: path, Kind: "docs", Auto: &rule}
			continue
		}
		if i := slices.IndexFunc(v.mounts, func(m mount) bool { return m.Path == path }); i >= 0 {
			v.mounts[i].Auto = &rule
		}
	}
	if err = actions.Err(); err != nil {
		return err
	}
	d.route.Store(&v)
	return nil
}
func (d *managedDecoys) save(ctx context.Context, plan, site string, ms []mount) error {
	var base mount
	if old := d.route.Load(); old != nil && old.plan == plan {
		base = old.base
	}
	return d.saveRoutes(ctx, plan, site, ms, base)
}
func (d *managedDecoys) saveRoutes(ctx context.Context, plan, site string, ms []mount, base mount) error {
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM reserved_path; DELETE FROM local_mounts; DELETE FROM trap_actions; DELETE FROM trap_bindings"); err != nil {
		return err
	}
	for _, m := range ms {
		if m.Bundle != nil {
			raw, err := json.Marshal(m.Bundle)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO trap_bindings VALUES(?,?)", m.Path, raw); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("INSERT INTO local_mounts VALUES(?,?,?,?,?)", plan, site, m.Path, m.Kind, m.Created); err != nil {
			return err
		}
	}
	for _, m := range append(slices.Clone(ms), base) {
		if m.Auto == nil {
			continue
		}
		data, err := json.Marshal(m.Auto)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO trap_actions VALUES(?,?,?,?,?)", plan, site, m.Path, data, m.Path == base.Path); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	next := &routeSet{plan: plan, site: site, mounts: ms, base: base}
	old := d.route.Swap(next)
	d.releaseRemoved(next, old)
	return nil
}

// Retain compatibility with the original single-path Nginx command.
func (d *managedDecoys) set(ctx context.Context, p *gateway.Plan, path string) error {
	if ms := d.paths(p.ID); len(ms) > 1 || len(ms) == 1 && ms[0].Bundle != nil {
		return errors.New("已有多个挂载，请在蜜罐列表逐条调整")
	}
	if path == "" {
		return d.save(ctx, p.ID, p.Domain, nil)
	}
	if err := checkVacancy(ctx, contracts.Policy{}, p, path); err != nil {
		return err
	}
	return d.save(ctx, p.ID, p.Domain, []mount{{Path: path, Kind: "docs", Created: time.Now().UnixMilli()}})
}

var validMountPath = regexp.MustCompile(`^/\.well-known/firebreak-decoy/[a-zA-Z0-9_.\-/]+$`)

func checkVacancy(ctx context.Context, c contracts.Policy, p *gateway.Plan, path string) error {
	domain := c.Site
	if p != nil {
		domain = p.Domain
	}
	if _, err := local.Normalize(contracts.Policy{Site: domain, Mode: contracts.WAF, Origin: "http://127.0.0.1", DecoyPath: path}); err != nil {
		return err
	}
	if !validMountPath.MatchString(path) {
		return errors.New("请使用英文字母、数字、点号、斜线、下划线或短横线")
	}
	return probeVacancy(ctx, c, p, path)
}
func probeVacancy(ctx context.Context, c contracts.Policy, p *gateway.Plan, path string) error {
	domain := c.Site
	if p != nil {
		domain = p.Domain
	}
	if p == nil && c.Mode == contracts.Honeypot {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	check := func(origin string, tlsName string) error {
		u, err := url.Parse(origin)
		if err != nil {
			return err
		}
		u.Path = path
		if u.EscapedPath() != path {
			return errors.New("请使用无须转义的路径")
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if err != nil {
			return err
		}
		req.Host = domain
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tlsName}}
		res, err := tr.RoundTrip(req)
		if err != nil {
			return errors.New("无法验证原站路径，请检查地址和证书")
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			return errors.New("原站未返回 404，已保留业务路径")
		}
		return nil
	}
	if p == nil {
		return check(c.Origin, "")
	}
	if p.Error != "" || len(p.Entries) == 0 {
		return errors.New("请先核对 Nginx 接入状态")
	}
	for _, entry := range p.Entries {
		if entry.BackendPort <= 0 {
			return errors.New("该入口不能验证原站路径")
		}
		scheme := "http"
		if entry.TLS {
			scheme = "https"
		}
		if err := check(scheme+"://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(entry.BackendPort)), domain); err != nil {
			return err
		}
	}
	return nil
}
func (s *server) changeMount(ctx context.Context, q mountEdit) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("配置正在更新，请重试")
	}
	defer s.mu.Unlock()
	site, err := s.policySite(ctx)
	if err != nil {
		return nil, err
	}
	c, p := s.App.Current(), s.plan(ctx)
	key := manualKey(c)
	if !q.Confirm || q.Site != site || q.Revision != c.Revision || p != nil && p.ID != q.PlanID || p == nil && q.PlanID != "" {
		return nil, errors.New("请核对当前网站、版本和挂载路径")
	}
	if p != nil {
		key = p.ID
	}
	ms := s.decoys.paths(key)
	if err = q.Auto.validate(); err != nil {
		return nil, err
	}
	if q.Auto.legacy() {
		if p, ok := s.decoys.packageByID(q.Kind); ok && !p.Retired && (q.Action == "mount" || !q.Auto.equal(q.Previous)) {
			return nil, errors.New("请按 Yak 脚本上报的线索设置封禁")
		}
	}
	switch q.Action {
	case "configure":
		if q.Bundle == nil {
			return nil, errors.New("缺少包部署配置")
		}
		return s.mountPackage(ctx, q, c, p, key, site, s.decoys.list(c, p), ms)
	case "mount":
		all := s.decoys.list(c, p)
		if len(all) >= maxDecoys {
			return nil, errors.New("最多同时挂载 3 个蜜罐")
		}
		if q.Bundle != nil {
			return s.mountPackage(ctx, q, c, p, key, site, all, ms)
		}
		if t, ok := s.decoys.template(q.Kind); !ok || (!t.Builtin || q.ScriptRevision != 0) && q.ScriptRevision != t.Revision {
			return nil, errors.New("蜜罐脚本已变更，请刷新后重新选择")
		}
		if err = (mount{Path: q.Path}).conflict(all); err != nil {
			return nil, err
		}
		if err = checkVacancy(ctx, c, p, q.Path); err != nil {
			return nil, err
		}
		ms = append(slices.Clone(ms), mount{Path: q.Path, Kind: q.Kind, Created: time.Now().UnixMilli(), Auto: q.Auto})
	case "policy":
		matches := func(m mount) bool {
			return m.Path == q.Path && m.Kind == q.Kind && m.Created == q.Created && (m.Bundle == nil || m.Bundle.Updated == q.Updated) && m.Auto.equal(q.Previous)
		}
		if b := s.decoys.baseMount(c); p == nil && b.Path != "" && matches(b) {
			b.Auto = q.Auto
			return true, s.decoys.saveRoutes(ctx, key, site, ms, b)
		}
		i := slices.IndexFunc(ms, matches)
		if i < 0 {
			return nil, errors.New("挂载或封禁设置已变更，请刷新")
		}
		ms = slices.Clone(ms)
		ms[i].Auto = q.Auto
	case "unmount":
		if q.Path != "" && c.DecoyPath == q.Path && q.Created == 0 {
			if err = s.decoys.clearBase(ctx, c); err != nil {
				return nil, err
			}
			c.DecoyPath = ""
			return true, s.App.Apply(c)
		}
		idx := slices.IndexFunc(ms, func(m mount) bool {
			return m.Path == q.Path && m.Created == q.Created && m.Kind == q.Kind && (m.Bundle == nil || m.Bundle.Updated == q.Updated)
		})
		if idx < 0 {
			return nil, errors.New("挂载已变更，请刷新")
		}
		ms = slices.Delete(slices.Clone(ms), idx, idx+1)
	default:
		return nil, errors.New("未知挂载操作")
	}
	return true, s.decoys.save(ctx, key, site, ms)
}

// Count only visits since this copy of a built-in was mounted. An isolated
// site's catch-all is a separate slot from its more specific routes.
func (s *server) mountStats(ctx context.Context) (any, error) {
	site, err := s.analysisSite(ctx)
	if err != nil {
		return nil, err
	}
	ms := s.decoys.list(s.App.Current(), s.plan(ctx))
	out := map[string]any{}
	for _, m := range ms {
		var count, important int
		var raw []byte
		// With a single MAX, SQLite returns the data column of that same row.
		var seq int64
		if err = s.db.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(important),0),coalesce(max(seq),0),data FROM trap_captures WHERE site=? AND kind=? AND mount_path=? AND created>=?`, site, m.Kind, m.Path, max(time.Now().Add(-7*24*time.Hour).Unix(), m.Created/1000)).Scan(&count, &important, &seq, &raw); err != nil {
			return nil, err
		}
		var latest *trapCapture
		if seq > 0 {
			if err = json.Unmarshal(raw, &latest); err != nil {
				return nil, err
			}
		}
		out[m.Path] = map[string]any{"count": count, "last": latest, "important": important}
	}
	return out, nil
}
