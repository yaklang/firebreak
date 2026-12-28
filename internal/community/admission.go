package community

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/discovery"
	"github.com/yaklang/firebreak/edge"
	local "github.com/yaklang/firebreak/gateway"
	gateway "github.com/yaklang/firebreak/internal/admission"
	"github.com/yaklang/firebreak/policy"
)

type inventory struct {
	mu      sync.Mutex
	report  *discovery.Report
	collect func(context.Context, discovery.Options) (*discovery.Report, error)
}
type candidate struct {
	Domain  string   `json:"domain"`
	Engine  string   `json:"engine"`
	Ports   []int    `json:"ports"`
	TLS     bool     `json:"tls"`
	Config  string   `json:"config"`
	Runtime string   `json:"runtime"`
	IDs     []string `json:"-"`
}

func candidates(r *discovery.Report) []candidate {
	out := []candidate{}
	byName := map[string]*candidate{}
	if r == nil {
		return out
	}
	for _, site := range r.Sites {
		if site.Kind != "website" || site.ManagedRole != "" {
			continue
		}
		names := site.Names
		if len(names) == 0 {
			for _, b := range site.Bindings {
				if ip := net.ParseIP(b.Address); ip != nil && !ip.IsUnspecified() {
					names = append(names, b.Address)
				}
			}
		}
		for _, name := range names {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if name == "" || name == "_" || strings.ContainsAny(name, " *~$\\/") {
				continue
			}
			key := site.Engine + "|" + name
			v := byName[key]
			if v == nil {
				v = &candidate{Domain: name, Engine: site.Engine, Config: site.Source.File, Runtime: site.Runtime, Ports: []int{}}
				byName[key] = v
			}
			v.IDs = add(v.IDs, site.ID)
			for _, b := range site.Bindings {
				if b.Port > 0 {
					v.Ports = add(v.Ports, b.Port)
				}
				v.TLS = v.TLS || b.TLS
			}
		}
	}
	for _, v := range byName {
		sort.Ints(v.Ports)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Engine == out[j].Engine {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Engine == "nginx" || out[j].Engine != "nginx" && out[i].Engine < out[j].Engine
	})
	return out
}
func add[T comparable](xs []T, x T) []T {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}
func (i *inventory) LocalReport(ctx context.Context) (*discovery.Report, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.report != nil && time.Since(i.report.ObservedAt) < 20*time.Second {
		return i.report, nil
	}
	return i.refresh(ctx)
}
func (i *inventory) Invalidate() { i.mu.Lock(); defer i.mu.Unlock(); i.report = nil }
func (i *inventory) refresh(ctx context.Context) (*discovery.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	opt := discovery.Options{NoContainers: true, NoServices: true, NoScan: true}
	if cfg := os.Getenv("FIREBREAK_NGINX_CONFIG"); cfg != "" {
		opt.Configs = []discovery.ConfigInput{{Engine: "nginx", Path: cfg}}
	}
	collect := i.collect
	if collect == nil {
		collect = discovery.Discover
	}
	var err error
	i.report, err = collect(ctx, opt)
	return i.report, err
}
func (i *inventory) scan(ctx context.Context) (any, error) {
	if !i.mu.TryLock() {
		return nil, errors.New("配置检测进行中，请稍后重试")
	}
	defer i.mu.Unlock()
	r, err := i.refresh(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sites": candidates(r), "at": r.ObservedAt, "state": r.State}, nil
}
func (s *server) plan(ctx context.Context) *gateway.Plan {
	result, _ := s.sites.Execute(ctx, gateway.Command{Action: "list"})
	payload, _ := result.(map[string]any)
	plans, _ := payload["items"].([]gateway.Plan)
	for _, p := range plans {
		switch p.State {
		case "prepared", "checked", "active", "recovery_required":
			p.Files = nil

			return &p
		}
	}
	return nil
}
func (s *server) status(ctx context.Context, u user) any {
	p := s.plan(ctx)
	state := s.App.Status()
	state.Stored += s.decoys.stored.Load()
	state.Dropped += s.decoys.dropped.Load()
	state.Queue += len(s.decoys.events)
	report := s.Engine.Report()
	key := strconv.FormatInt(state.Policy.Revision, 10)
	if p != nil {
		key = p.ID
		state.Stats.Requests = p.Requests
		state.Stats.Blocked = report.Blocked
		state.Stats.Skipped = report.ObservationSkipped
		state.Stats.Partial = report.ObservationTruncated
		state.Stats.Failed = report.ObservationErrors
	}
	var paused *contracts.Policy
	if u.Role == "admin" && p == nil {
		paused = s.App.PausedWAF(state.Policy)
	}
	if u.Role != "admin" {
		state.Policy.Origin = ""
	}
	var minutes, models int
	_ = s.db.QueryRow("SELECT minutes,(SELECT count(*) FROM ai_model_profiles) FROM schedule WHERE id=1").Scan(&minutes, &models)
	mounts := s.decoys.list(state.Policy, p)
	result := map[string]any{"pausedWaf": paused, "mounts": mounts, "localRouting": s.localRouting, "user": u, "engine": report.SecVec, "secvecVersion": policy.SecVecVersion, "semanticHTTP": policy.SecVecHTTPEnabled, "observed": report.Observed, "inspected": report.Inspected, "wouldBlock": report.WouldBlock, "generation": report.Generation, "rules": len(report.Rules), "edge": state, "plan": p, "listen": edge.BusinessAddress(s.Business, state.Policy), "defaultListen": s.Business, "localProxy": s.LocalProxy, "ai": models > 0, "minutes": minutes, "nginxDecoyPath": s.decoys.current(p), "traffic": s.traffic.read(key)}
	status := map[string]any{}
	if x := s.insights.xdr; x != nil {
		status = x.status()
	}
	if s.executor != nil {
		status["actions"] = s.actionStatus()
	}
	if x := s.insights.intel; x != nil {
		site := state.Policy.Site
		if p != nil {
			site = p.Domain
		}
		status["intel"] = x.status(siteName(site), s.insights.xdr != nil)
	}
	if len(status) > 0 {
		result["openxdr"] = status
	}
	return result
}

type change struct {
	Action       string    `json:"action"`
	Revision     int64     `json:"revision"`
	PlanID       string    `json:"planId"`
	Domain       string    `json:"domain"`
	Mode         string    `json:"mode"`
	Origin       string    `json:"origin"`
	Enforce      *bool     `json:"enforce,omitempty"`
	DecoyPath    string    `json:"decoyPath"`
	WebPage      string    `json:"webPage"`
	WebBind      string    `json:"webBind"`
	WebPort      int       `json:"webPort"`
	UpdatedAt    time.Time `json:"updatedAt"`
	PreviousPath string    `json:"previousPath"`
	Confirm      bool      `json:"confirm"`
}

func (s *server) changeSite(ctx context.Context, q change) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("配置正在更新，请稍后重试")
	}
	defer s.mu.Unlock()
	p := s.plan(ctx)
	old := s.App.Current()
	if q.Revision != old.Revision {
		return nil, edge.ErrConflict
	}
	if q.Action == "mode" {
		if !q.Confirm || q.Enforce == nil {
			return nil, errors.New("请确认网站防护模式变更")
		}
		if p == nil {
			// The shortcut only changes enforcement. Do not round-trip the
			// origin, mounts or any other policy fields through the browser.
			if q.PlanID != "" || old.Mode != contracts.WAF || old.Site == "" || old.Site != q.Domain {
				return nil, errors.New("请核对当前 WAF 网站")
			}
			if old.Enforce != *q.Enforce {
				old.Enforce = *q.Enforce
				if err := s.App.Apply(old); err != nil {
					return nil, err
				}
			}
			return s.App.Current(), nil
		}
		if p.State != "active" || p.Observation == "nginx-log" {
			return nil, errors.New("当前接入方式不支持切换防护模式")
		}
	}
	if q.Action == "detach" {
		if p != nil || !q.Confirm || q.Domain != old.Site {
			return nil, errors.New("请确认要移除的站点")
		}
		if err := s.App.Detach(q.Revision); err != nil {
			return nil, err
		}
		return true, s.decoys.save(context.WithoutCancel(ctx), "", "", nil)
	}
	// Default a new WAF to interception. An omitted field in an update must
	// never switch an operator's existing observation-only site to enforce.
	enforce := q.Mode != contracts.Honeypot
	if q.Enforce != nil {
		enforce = *q.Enforce
	} else if old.Mode == contracts.WAF && q.Mode == contracts.WAF {
		enforce = old.Enforce
	} else if q.Mode == contracts.WAF && old.Mode == contracts.Honeypot {
		if paused := s.App.PausedWAF(old); paused != nil {
			enforce = paused.Enforce
		}
	}
	if q.Action == "manual" || q.Action == "probe" {
		if p != nil {
			return nil, errors.New("已有 Nginx 计划，请先取消或恢复原配置")
		}
		// Preserve the local journal and paused policy on WAF -> trap.
		// A fresh trap gets a single host-independent key from Normalize.
		if q.Mode == contracts.Honeypot && q.Domain == "" {
			q.Domain = old.Site
		}
		if q.WebBind != "" && s.LocalProxy {
			return nil, errors.New("本机代理模式不能更改监听地址")
		}
		next, err := local.Normalize(contracts.Policy{Site: q.Domain, WebBind: q.WebBind, Revision: q.Revision, Mode: q.Mode, Origin: q.Origin, Enforce: enforce, DecoyPath: q.DecoyPath, WebPage: q.WebPage, WebPort: q.WebPort})
		if err != nil {
			return nil, err
		}
		bindFirstSite := old.Mode == contracts.Honeypot && old.Site == contracts.StandaloneSite && next.Mode == contracts.WAF
		if old.Site != "" && old.Site != next.Site && !bindFirstSite {
			return nil, errors.New("社区版仅支持一个网站，请先移除原网站")
		}
		// Preflight and apply must agree, even if another administrator
		// changed a mount or auto-ban rule after the form was opened.
		if old.Site != "" && old.Mode != next.Mode {
			if old.DecoyPath != "" || len(s.decoys.paths(manualKey(old))) > 0 {
				return nil, errors.New("请先卸载现有蜜罐再切换网站类型")
			}
			if s.decoys.baseMount(old).Auto != nil {
				return nil, errors.New("请先关闭入口自动封禁，再切换模式")
			}
		}
		if _, port, _ := net.SplitHostPort(edge.BusinessAddress(s.Business, next)); port != "" {
			if _, adminPort, _ := net.SplitHostPort(s.Management); adminPort == port {
				return nil, errors.New("蜜罐与管理端不能使用相同端口")
			}
		}
		if q.Action == "probe" {
			if err := s.App.CheckListener(next); err != nil {
				return nil, err
			}
		}
		if next.Mode == contracts.WAF {
			u, _ := url.Parse(next.Origin)
			port := u.Port()
			if port == "" {
				port = "80"
				if u.Scheme == "https" {
					port = "443"
				}
			}
			for _, addr := range []string{s.Business, s.Management, edge.BusinessAddress(s.Business, old)} {
				_, used, _ := net.SplitHostPort(addr)
				if port == used {
					ips, e := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
					if e != nil {
						return nil, e
					}
					for _, ip := range ips {
						if ip.IP.IsLoopback() || ip.IP.IsUnspecified() {
							return nil, errors.New("回源地址不能指向本机管理端或业务端")
						}
					}
				}
			}
			if q.Action == "probe" {
				ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, "HEAD", next.Origin, nil)
				if err != nil {
					return nil, err
				}
				req.Host = next.Site
				tr := &http.Transport{DisableKeepAlives: true}
				res, err := tr.RoundTrip(req)
				if err != nil {
					return nil, errors.New("无法连接上游，请检查端口、协议和证书")
				}
				res.Body.Close()
				return map[string]int{"status": res.StatusCode}, nil
			}
		}
		if q.Action == "probe" {
			return true, nil
		}
		if !q.Confirm {
			return nil, errors.New("请确认站点与防护范围")
		}
		if old.Site != "" {
			mounts := s.decoys.paths(manualKey(old))
			if next.DecoyPath != "" && len(mounts) >= maxDecoys {
				return nil, errors.New("最多挂载 3 个蜜罐")
			}
			for _, m := range mounts {
				if next.DecoyPath != "" && (mount{Path: next.DecoyPath}).conflict([]mount{m}) != nil {
					return nil, errors.New("该路径已经挂载")
				}
				if next.Origin != old.Origin {
					if err = m.verifyVacancies(ctx, next, nil); err != nil {
						return nil, err
					}
				}
			}
		} else {
			if err = s.activateAccess(next.Site); err != nil {
				return nil, err
			}
			if len(s.decoys.paths(manualKey(next))) > 0 {
				if err = s.decoys.save(ctx, "", "", nil); err != nil {
					return nil, err
				}
			}
		}
		if old.Site != "" && (old.DecoyPath != next.DecoyPath || old.Mode != next.Mode) {
			if err = s.decoys.clearBase(ctx, old); err != nil {
				return nil, err
			}
		}
		if bindFirstSite {
			previous := s.access.state.Load()
			if err = s.activateAccess(next.Site); err != nil {
				return nil, err
			}
			defer func() {
				if s.App.Current().Site == old.Site {
					s.access.state.Store(previous)
				}
			}()
		}
		if err = s.App.Apply(next); err != nil {
			return nil, err
		}
		return s.App.Current(), nil
	}
	if old.Site != "" {
		return nil, errors.New("社区版只允许一个网站，请先移除当前站点")
	}
	cmd := gateway.Command{Action: q.Action, PlanID: q.PlanID}
	protection := "observe"
	if enforce {
		protection = "enforce"
	}
	if q.Action == "prepare" {
		if p != nil {
			return nil, errors.New("已有待处理或已接入的网站")
		}
		report, err := s.inv.LocalReport(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range candidates(report) {
			if v.Domain == q.Domain && v.Engine == "nginx" {
				cmd.Domain = v.Domain
				cmd.SiteIDs = v.IDs
				cmd.ProtectionMode = protection
				break
			}
		}
		if len(cmd.SiteIDs) == 0 {
			return nil, errors.New("未在本机检测到该 Nginx 域名，请重新检测")
		}
	} else {
		if p == nil || p.ID != q.PlanID || p.Domain != q.Domain || !p.UpdatedAt.Equal(q.UpdatedAt) {
			return nil, errors.New("接入计划已变更，请刷新")
		}
		switch q.Action {
		case "decoy":
			if !q.Confirm || p.State != "active" || p.Observation == "nginx-log" || s.decoys.current(p) != q.PreviousPath {
				return nil, errors.New("请核对当前 Nginx 计划和诱导路径")
			}
			return true, s.decoys.set(ctx, p, q.DecoyPath)
		case "check":
		case "activate", "rollback", "mode":
			if !q.Confirm {
				return nil, errors.New("请确认本次配置变更")
			}
			if q.Action == "mode" {
				cmd.ProtectionMode = protection
			}
		default:
			return nil, errors.New("不支持此操作")
		}
	}
	if q.Action == "activate" {
		if err := s.activateAccess(p.Domain); err != nil {
			return nil, err
		}
	}
	result, err := s.sites.Execute(ctx, cmd)
	if err != nil {
		return nil, err
	}
	plan, ok := result.(gateway.Plan)
	if !ok {
		return nil, errors.New("接入状态异常")
	}
	if q.Action == "rollback" && plan.State != "active" {
		if err = s.decoys.save(context.WithoutCancel(ctx), "", "", nil); err != nil {
			return nil, err
		}
	}
	plan.Files = nil

	return plan, nil
}
