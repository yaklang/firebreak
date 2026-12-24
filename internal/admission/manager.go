package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/shirou/gopsutil/v4/process"
	"github.com/yaklang/firebreak/discovery"
	protection "github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/internal/netguard"
)

const maxTerminalPlans = 16

var defaultGatewayGuard = netguard.New(netguard.Options{})

type Manager struct {
	mu        sync.Mutex
	opts      Options
	plans     map[string]*record
	closed    bool
	readView  atomic.Pointer[[]Plan]
	admission *netguard.Guard
}

func (m *Manager) admissionGuard() *netguard.Guard {
	if m != nil && m.admission != nil {
		return m.admission
	}
	return defaultGatewayGuard
}

func New(ctx context.Context, opts Options) (*Manager, error) {
	if opts.Protection == nil {
		engine, err := protection.NewLocal()
		if err != nil {
			return nil, err
		}
		opts.Protection = engine
	}
	dir, e := filepath.Abs(opts.Directory)
	if e != nil {
		return nil, e
	}
	opts.Directory = dir
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	if opts.Run == nil {
		opts.Run = runNginx
	}
	m := &Manager{opts: opts, plans: map[string]*record{}, admission: netguard.New(opts.Admission)}
	files, e := filepath.Glob(filepath.Join(dir, "*", "state.json"))
	if e != nil {
		return nil, e
	}
	for _, path := range files {
		data, e := os.ReadFile(path)
		if e != nil {
			slog.Error("skipping unreadable website state; other sites continue", "path", path, "error", e)
			continue
		}
		var r record
		if e = json.Unmarshal(data, &r); e != nil {
			slog.Error("skipping corrupted website state; other sites continue", "path", path, "error", e)
			continue
		}
		if uuid.Validate(r.Plan.ID) != nil || filepath.Base(filepath.Dir(path)) != r.Plan.ID {
			slog.Error("skipping invalid website plan identity; other sites continue", "path", path, "plan", r.Plan.ID)
			continue
		}
		if opts.ObserveOnly {
			r.shadow = true
		}
		if opts.ObserveOnly || r.Plan.Observation == "nginx-log" {
			r.Plan.ProtectionMode = "observe"
		}
		if r.Plan.ProtectionMode == "" {
			r.Plan.ProtectionMode = "enforce"
		}
		if r.Plan.ProtectionMode != "enforce" && r.Plan.ProtectionMode != "observe" {
			slog.Warn("resetting invalid website protection mode to observe", "plan", r.Plan.ID, "domain", r.Plan.Domain, "mode", r.Plan.ProtectionMode)
			r.Plan.ProtectionMode = "observe"
		}
		r.observe.Store(r.Plan.ProtectionMode == "observe")
		r.requests.Store(r.Plan.Requests)
		m.plans[r.Plan.ID] = &r
		if r.Plan.State == "active" || r.Plan.State == "recovery_required" {
			if e = m.start(&r); e != nil {
				slog.Error("failed to restore website listener; isolating site so other websites remain active",
					"plan", r.Plan.ID, "domain", r.Plan.Domain, "error", e)
				r.Plan.State = "recovery_required"
				r.Plan.Error = fmt.Sprintf("恢复网站 %s 的 Edge 端口失败：%v", r.Plan.Domain, e)
				_ = m.save(&r)
			}
		} else if r.Plan.State == "activating" || r.Plan.State == "rolling_back" {
			if e = m.restore(ctx, &r); e != nil {
				slog.Error("failed to recover interrupted website transaction; isolating site",
					"plan", r.Plan.ID, "domain", r.Plan.Domain, "error", e)
				r.Plan.State = "recovery_required"
				r.Plan.Error = fmt.Sprintf("恢复中断的网站事务失败：%v", e)
				_ = m.save(&r)
			} else {
				r.Plan.State = "rolled_back"
				r.Plan.Error = "上次部署被中断，已恢复原配置"
				_ = m.save(&r)
			}
		} else if r.Plan.State == "checked" {
			r.Plan.State = "prepared"
			r.Plan.Checks = nil
			_ = m.save(&r)
		} else if isTerminalPlanState(r.Plan.State) {
			m.compactTerminalRecordLocked(&r)
			_ = m.writePlanState(&r)
		}
	}
	m.pruneTerminalPlansLocked()
	m.publishPlans()
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				m.Close()
				return
			case <-ticker.C:
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							m.opts.Protection.RecordRecoveredPanic()
							slog.Error("gateway expiry sweep panic recovered", "panic", rec)
						}
					}()
					m.mu.Lock()
					defer m.mu.Unlock()
					if m.closed {
						return
					}
					for _, r := range m.plans {
						if (r.Plan.State == "prepared" || r.Plan.State == "checked") && time.Since(r.Plan.UpdatedAt) > 15*time.Minute {
							m.stop(r)
							r.Plan.State = "expired"
							_ = m.save(r)
						}
					}
					m.publishPlans()
				}()
			}
		}
	}()
	return m, nil
}
func runNginx(ctx context.Context, binary string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Nginx diagnostics may be large. A fixed-size writer bounds retained output.
	var output limitedOutput
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout = &output
	cmd.Stderr = &output
	e := cmd.Run()
	return output.String(), e
}

type limitedOutput struct{ data []byte }

func (b *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if left := 16384 - len(b.data); left > 0 {
		if len(p) > left {
			p = p[:left]
		}
		b.data = append(b.data, p...)
	}
	return n, nil
}
func (b *limitedOutput) String() string { return string(b.data) }
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	// Stop accepting requests first, so Nginx can fall back to its preserved
	// origin, while requests already accepted by Edge finish normally.
	drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var pending sync.WaitGroup
	for _, r := range m.plans {
		if r.server != nil {
			pending.Add(1)
			go func(server *http.Server) {
				defer pending.Done()
				_ = server.Shutdown(drain)
			}(r.server)
		}
	}
	pending.Wait()
	for _, r := range m.plans {
		m.stop(r)
		if !isTerminalPlanState(r.Plan.State) {
			_ = m.save(r)
		}
	}
}

func isTerminalPlanState(state string) bool {
	return state == "expired" || state == "rolled_back"
}

func (m *Manager) compactTerminalRecordLocked(r *record) {
	if r == nil {
		return
	}
	r.Original = nil
	r.Candidate = nil
	r.Plan.Files = nil
	r.Includes = nil
	r.Certs = nil
	if m.opts.Directory != "" && r.Plan.ID != "" {
		dir := m.directory(r)
		_ = os.RemoveAll(filepath.Join(dir, "candidate"))
		_ = os.RemoveAll(filepath.Join(dir, "verify"))
		_ = os.Remove(filepath.Join(dir, "state.next"))
	}
}

func (m *Manager) pruneTerminalPlansLocked() {
	if len(m.plans) <= maxTerminalPlans {
		return
	}
	var terminal []*record
	for _, r := range m.plans {
		if r != nil && isTerminalPlanState(r.Plan.State) && r.server == nil && r.logSocket == nil {
			terminal = append(terminal, r)
		}
	}
	if len(terminal) <= maxTerminalPlans {
		return
	}
	sort.Slice(terminal, func(i, j int) bool {
		ti, tj := terminal[i].Plan.UpdatedAt, terminal[j].Plan.UpdatedAt
		if ti.IsZero() {
			ti = terminal[i].Plan.CreatedAt
		}
		if tj.IsZero() {
			tj = terminal[j].Plan.CreatedAt
		}
		return ti.After(tj)
	})
	for _, victim := range terminal[maxTerminalPlans:] {
		dir := m.directory(victim)
		delete(m.plans, victim.Plan.ID)
		if m.opts.Directory != "" && victim.Plan.ID != "" {
			_ = os.RemoveAll(dir)
		}
	}
}

func (m *Manager) directory(r *record) string { return filepath.Join(m.opts.Directory, r.Plan.ID) }
func (m *Manager) save(r *record) error {
	r.Plan.UpdatedAt = time.Now().UTC()
	r.Plan.Requests = r.requests.Load()
	terminal := isTerminalPlanState(r.Plan.State)
	if terminal {
		m.compactTerminalRecordLocked(r)
	}
	if err := m.writePlanState(r); err != nil {
		return err
	}
	if terminal {
		m.pruneTerminalPlansLocked()
	}
	return nil
}

func (m *Manager) writePlanState(r *record) error {
	data, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	dir := m.directory(r)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	tmp := filepath.Join(dir, "state.next")
	if e = os.WriteFile(tmp, data, 0600); e != nil {
		return e
	}
	f, e := os.OpenFile(tmp, os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	e = errors.Join(f.Sync(), f.Close())
	if e != nil {
		return e
	}
	return os.Rename(tmp, filepath.Join(dir, "state.json"))
}
func (m *Manager) protectionState() string {
	if m.opts.Protection.LocalSecVecEnforcement() {
		return "enforcing"
	}
	state := "no_rules"
	for _, v := range m.opts.Protection.Report().Rules {
		if v.Definition.Action == "block" || v.Definition.Action == "threshold" || v.Definition.Action == "rate_limit" {
			return "enforcing"
		}
		state = "observing"
	}
	return state
}

func (m *Manager) planProtection(r *record) string {
	if m.opts.ObserveOnly || r.observe.Load() {
		return "observing"
	}
	return m.protectionState()
}
func (m *Manager) list() []Plan {
	items := make([]Plan, 0, len(m.plans))
	for _, r := range m.plans {
		p := r.Plan
		p.Protection = m.planProtection(r)
		p.Requests = r.requests.Load()
		p.Files = nil
		if p.State == "active" {
			if e := m.activeUnchanged(r); e != nil {
				p.Error = e.Error()
			}
		}
		items = append(items, p)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
	return items
}
func (m *Manager) Execute(ctx context.Context, command Command) (any, error) {
	if command.Action == "list" {
		if m.mu.TryLock() {
			defer m.mu.Unlock()
			items := m.list()
			m.storePlans(items)
			return map[string]any{"items": items}, nil
		}
		items := []Plan{}
		if view := m.readView.Load(); view != nil {
			items = clonePlans(*view)
		}
		return map[string]any{"items": items, "updating": true}, nil
	}
	m.mu.Lock()
	defer func() { m.publishPlans(); m.mu.Unlock() }()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if m.closed {
		return nil, errors.New("Edge 正在停止")
	}
	if command.Action == "list" {
		return map[string]any{"items": m.list()}, nil
	}
	if command.ProtectionMode != "" && command.ProtectionMode != "enforce" && command.ProtectionMode != "observe" {
		return nil, errors.New("网站防护模式无效")
	}
	if command.Action == "prepare" {
		return m.prepare(ctx, command)
	}
	r := m.plans[command.PlanID]
	if r == nil {
		return nil, errors.New("接入计划不存在，请重新选择网站")
	}
	var e error
	switch command.Action {
	case "mode":
		if command.ProtectionMode == "" {
			return nil, errors.New("请选择网站防护模式")
		}
		if command.ProtectionMode == "enforce" && r.Plan.Observation == "nginx-log" {
			return nil, errors.New("此网站由 Nginx 日志旁路观察，保留客户端证书认证，只支持观察放行")
		}
		if r.Plan.State != "active" && r.Plan.State != "prepared" && r.Plan.State != "checked" {
			return nil, errors.New("当前接入状态不能切换模式")
		}
		old := r.Plan.ProtectionMode
		oldError := r.Plan.Error
		r.Plan.Error = ""
		r.Plan.ProtectionMode = command.ProtectionMode
		if e = m.save(r); e != nil {
			r.Plan.ProtectionMode = old
			r.Plan.Error = oldError
			return nil, e
		}
		r.observe.Store(command.ProtectionMode == "observe")
	case "get":
	case "check":
		e = m.check(ctx, r)
	case "activate":
		e = m.activate(ctx, r)
	case "rollback":
		e = m.rollback(ctx, r)
	default:
		return nil, errors.New("未知的网站接入操作")
	}
	if e != nil {
		r.Plan.Error = e.Error()
		_ = m.save(r)
	}
	r.Plan.Requests = r.requests.Load()
	r.Plan.Protection = m.planProtection(r)
	// Return the durable failure state so the UI retains diagnostics and recovery.
	result := r.Plan
	return result, nil
}
func (m *Manager) prepare(ctx context.Context, command Command) (Plan, error) {
	if runtime.GOOS == "windows" {
		return Plan{}, errors.New("Windows Nginx 请使用手动接入；自动上线需要原子配置替换")
	}
	domain := normalized(command.Domain)
	if !validDomain(domain) || len(command.SiteIDs) == 0 || len(command.SiteIDs) > 128 {
		return Plan{}, errors.New("请选择具体域名或 IP 网站")
	}
	for _, r := range m.plans {
		if r.Plan.Domain == domain && (r.Plan.State == "active" || r.Plan.State == "prepared" || r.Plan.State == "checked" || r.Plan.State == "recovery_required") {
			return r.Plan, nil
		}
	}
	for _, active := range m.plans {
		if !isTerminalPlanState(active.Plan.State) {
			return Plan{}, errors.New("社区版只允许一个网站")
		}
	}
	if m.opts.Inventory == nil {
		return Plan{}, errors.New("Edge 网站发现未启用")
	}
	report, e := m.opts.Inventory.LocalReport(ctx)
	if e != nil {
		return Plan{}, e
	}
	if report == nil || time.Since(report.ObservedAt) > time.Minute {
		return Plan{}, errors.New("请重新检测，获取最新网站状态")
	}
	// Config edits shift source-line identities for other domains sharing the
	// file. Reconcile stale UI identities against the same exact domain, while
	// retaining the rejection of an explicitly incomplete, current selection.
	if net.ParseIP(domain) == nil {
		known := map[string]discovery.Site{}
		for _, site := range report.Sites {
			known[site.ID] = site
		}
		stale := false
		for _, id := range command.SiteIDs {
			site, exists := known[id]
			if !exists {
				stale = true
				continue
			}
			belongs := false
			for _, name := range site.Names {
				if normalized(name) == domain {
					belongs = true
				}
			}
			if !belongs {
				stale = true
			}
		}
		if stale {
			command.SiteIDs = nil
			for _, site := range report.Sites {
				if site.ManagedRole == "origin" || site.ManagedRole == "fallback" {
					continue
				}
				for _, name := range site.Names {
					if normalized(name) == domain {
						command.SiteIDs = append(command.SiteIDs, site.ID)
						break
					}
				}
			}
			if len(command.SiteIDs) == 0 || len(command.SiteIDs) > 128 {
				return Plan{}, errors.New("域名入口已变化，请重新检测后确认接入范围")
			}
		}
	}
	// Shadow sites may share a file through an explicit dependency chain.
	// Pending transactions remain exclusive and rollback must follow the chain.
	dependencies := map[string]bool{}
	for _, site := range report.Sites {
		selected := false
		for _, id := range command.SiteIDs {
			if id == site.ID {
				selected = true
			}
		}
		if !selected {
			continue
		}
		path, err := realPath(site.Source.File)
		if err != nil {
			return Plan{}, err
		}
		for _, existing := range m.plans {
			if existing.Plan.State == "active" || existing.Plan.State == "recovery_required" || existing.Plan.State == "prepared" || existing.Plan.State == "checked" {
				if _, overlap := existing.Candidate[path]; overlap {
					if m.opts.ObserveOnly && existing.Plan.State == "active" {
						if err := m.activeUnchanged(existing); err != nil {
							return Plan{}, err
						}
						dependencies[existing.Plan.ID] = true
						continue
					}
					return Plan{}, fmt.Errorf("该配置文件已有 %s 的接入计划。请先恢复原配置，或将域名拆分为独立配置文件后重新检测", existing.Plan.Domain)
				}
			}
		}
	}
	wanted := map[string]bool{}
	for _, id := range command.SiteIDs {
		wanted[id] = true
	}
	var selected []discovery.Site
	logObservation := false
	serverIDs := map[string]bool{}
	for _, site := range report.Sites {
		if site.ManagedRole == "origin" || site.ManagedRole == "fallback" {
			continue
		}
		matches := false
		for _, name := range site.Names {
			if normalized(name) == domain {
				matches = true
			}
		}
		if matches && !wanted[site.ID] {
			return Plan{}, errors.New("请将同一域名的所有 HTTP / HTTPS 入口一并接入")
		}
		if !wanted[site.ID] {
			continue
		}
		if site.ManagedRole == "entry" && m.plans[site.ManagedPlanID] == nil {
			return Plan{}, errors.New("此网站已由其他 Edge 接入，请到对应节点管理，避免重复代理")
		}
		if site.Engine != "nginx" || site.Kind != "website" {
			return Plan{}, errors.New("自动上线当前支持 Nginx；其他服务器仍可查看详情并手动接入")
		}
		if !matches {
			if net.ParseIP(domain) == nil {
				return Plan{}, errors.New("选择的域名与网站记录不一致")
			}
			for _, name := range site.Names {
				if name != "_" && name != "" {
					return Plan{}, errors.New("IP 网站不能包含未选择的域名")
				}
			}
			allowed := false
			for _, b := range site.Bindings {
				if b.Address == domain || b.Address == "0.0.0.0" || b.Address == "::" {
					allowed = true
				}
			}
			if !allowed {
				return Plan{}, errors.New("IP 不属于所选监听入口")
			}
		}
		if site.Runtime != "listener_observed" && site.Runtime != "conditional" {
			return Plan{}, errors.New("该网站尚未观察到监听，不能直接上线")
		}
		for _, t := range site.TLSConfigurations {
			if t.ClientAuth != "" && t.ClientAuth != "off" && t.ClientAuth != "none" {
				if !m.opts.ObserveOnly && command.ProtectionMode != "observe" {
					return Plan{}, errors.New("客户端证书网站支持日志观察；如需拦截，请单独配置入口以保留客户端认证")
				}
				logObservation = true
			}
		}
		selected = append(selected, site)
		serverIDs[site.ServerID] = true
		delete(wanted, site.ID)
	}
	if len(wanted) > 0 || len(selected) == 0 || len(serverIDs) != 1 {
		return Plan{}, errors.New("网站记录过期或跨越多个 Nginx 实例，请重新检测并确认入口")
	}
	var server *discovery.Server
	for _, s := range report.Servers {
		if serverIDs[s.ID] {
			v := s
			server = &v
			break
		}
	}
	if server == nil || server.ConfigPath == "" {
		return Plan{}, errors.New("未识别 Nginx 主配置文件")
	}
	mode := command.ProtectionMode
	if mode == "" {
		mode = "enforce"
	}
	r := &record{Plan: Plan{ProtectionMode: mode, ID: uuid.NewString(), Domain: domain, Scope: "domain", SiteIDs: append([]string{}, command.SiteIDs...), State: "prepared", CreatedAt: time.Now().UTC(), Protection: "enforcing"}, Original: map[string]sourceFile{}, Candidate: map[string]string{}, Certs: map[int][]string{}}
	r.shadow = m.opts.ObserveOnly
	if logObservation {
		r.Plan.Observation = "nginx-log"
		r.LogToken = uuid.NewString()
	}
	for id := range dependencies {
		r.DependsOn = append(r.DependsOn, id)
	}
	sort.Strings(r.DependsOn)
	r.observe.Store(mode == "observe")
	if net.ParseIP(domain) != nil {
		r.Plan.Scope = "ip"
	}
	ok := false
	defer func() {
		if !ok {
			m.stop(r)
		}
	}()
	r.Root, e = realPath(server.ConfigPath)
	if e != nil {
		return Plan{}, e
	}
	var total int
	for _, file := range server.ConfigFiles {
		path, e := realPath(file.Path)
		if e != nil {
			return Plan{}, e
		}
		content, e := readConfig(path)
		if e != nil {
			return Plan{}, e
		}
		if digest(content.Content) != file.SHA256 {
			return Plan{}, errors.New("检测后配置已变化，请重新检测")
		}
		total += len(content.Content)
		if total > 8<<20 || len(r.Original) >= 256 {
			return Plan{}, errors.New("配置快照超出自动接入上限")
		}
		r.Original[path] = content
	}
	if _, exists := r.Original[r.Root]; !exists {
		return Plan{}, errors.New("主配置未被完整检测")
	}
	r.Binary = m.opts.Binary
	r.Prefix = m.opts.Prefix
	rootInvoker := false
	for _, p := range server.Processes {
		if os.Geteuid() == 0 {
			observed, err := process.NewProcessWithContext(ctx, p.PID)
			if err != nil {
				continue
			}
			uids, err := observed.UidsWithContext(ctx)
			if err != nil || len(uids) < 2 || uids[0] != 0 || uids[1] != 0 {
				continue
			}
			rootInvoker = true
		}
		if r.Binary == "" && p.Executable != "" {
			r.Binary = p.Executable
		}
		args := discovery.StartupArguments(p)
		for i, arg := range args {
			if arg == "-p" && i+1 < len(args) {
				r.Prefix = args[i+1]
			}
		}
	}
	if r.Binary == "" {
		r.Binary, e = exec.LookPath("nginx")
		if e != nil {
			return Plan{}, errors.New("未找到可执行的 Nginx")
		}
	}
	if !filepath.IsAbs(r.Binary) {
		r.Binary, e = filepath.Abs(r.Binary)
		if e != nil {
			return Plan{}, e
		}
	}
	if os.Geteuid() == 0 {
		if !rootInvoker {
			return Plan{}, errors.New("root Edge 只能接管 root 启动的 Nginx；请使用与 Nginx 主进程相同的用户运行 Edge")
		}
		r.Binary, e = realPath(r.Binary)
		if e != nil {
			return Plan{}, e
		}
		if e = trustedRootExecutable(r.Binary); e != nil {
			return Plan{}, e
		}
	}

	if r.Prefix == "" {
		output, err := m.opts.Run(ctx, r.Binary, "-V")
		if err != nil {
			return Plan{}, errors.New("无法识别本机 Nginx 构建参数")
		}
		match := regexp.MustCompile(`--prefix=([^\s'"]+)`).FindStringSubmatch(output)
		if len(match) == 2 {
			r.Prefix = match[1]
		} else {
			return Plan{}, errors.New("未识别 Nginx prefix，不能安全校验")
		}
	}
	if !filepath.IsAbs(r.Prefix) {
		return Plan{}, errors.New("Nginx prefix 必须是已识别的绝对路径")
	}
	rootNodes, err := discovery.ParseNginxDocument(r.Original[r.Root].Content)
	if err != nil {
		return Plan{}, err
	}
	rootNodes, err = r.expanded(rootNodes, 0)
	if err != nil {
		return Plan{}, err
	}
	for _, n := range rootNodes {
		if n.Name == "pid" && len(n.Args) == 1 {
			r.PIDFile = n.Args[0]
		}
	}
	if r.PIDFile == "" {
		output, err := m.opts.Run(ctx, r.Binary, "-V")
		if err != nil {
			return Plan{}, errors.New("无法确认 Nginx pid 路径")
		}
		match := regexp.MustCompile(`--pid-path=([^\s'"]+)`).FindStringSubmatch(output)
		if len(match) == 2 {
			r.PIDFile = match[1]
		} else {
			r.PIDFile = "logs/nginx.pid"
		}
	}
	if !filepath.IsAbs(r.PIDFile) {
		r.PIDFile = filepath.Join(r.Prefix, r.PIDFile)
	}
	if e = m.confirmProcess(ctx, r); e != nil {
		return Plan{}, e
	}
	r.Plan.EdgePort, e = r.port()
	if e != nil {
		return Plan{}, e
	}
	byFile := map[string][]edit{}
	used := map[string]bool{}
	for _, site := range selected {
		change, e := r.rewriteSite(site, domain, used)
		if e != nil {
			return Plan{}, e
		}
		path, _ := realPath(site.Source.File)
		byFile[path] = append(byFile[path], change)
	}
	keys := map[string]int{}
	for _, entry := range r.Plan.Entries {
		key := entryKey(entry)
		if port, exists := keys[key]; exists && port != entry.BackendPort {
			return Plan{}, errors.New("同一域名和端口在不同地址使用不同配置，请分开确认后接入")
		}
		keys[key] = entry.BackendPort
	}
	for path, edits := range byFile {
		content, e := replace(r.Original[path].Content, edits)
		if e != nil {
			return Plan{}, e
		}
		r.Candidate[path] = content
		r.Plan.Files = append(r.Plan.Files, File{Path: path, Content: content})
	}
	if r.Plan.Observation == "nginx-log" {
		if e = r.addLogFormat(); e != nil {
			return Plan{}, e
		}
	}
	sort.Slice(r.Plan.Files, func(i, j int) bool { return r.Plan.Files[i].Path < r.Plan.Files[j].Path })
	if data, err := json.Marshal(r.Plan); err != nil || len(data) > 7<<20 {
		return Plan{}, errors.New("网站配置超出自动接入预览上限")
	}
	if e = m.save(r); e != nil {
		return Plan{}, e
	}
	snapshot := filepath.Join(m.directory(r), "candidate")
	if e = os.MkdirAll(snapshot, 0700); e != nil {
		return Plan{}, e
	}
	if _, e = r.snapshot(snapshot); e != nil {
		return Plan{}, e
	}
	if e = m.save(r); e != nil {
		return Plan{}, e
	}
	m.plans[r.Plan.ID] = r
	ok = true
	return r.Plan, nil
}

func (r *record) unchanged(expectedCandidate bool) error {
	for path, original := range r.Original {
		expected := original.Content
		if expectedCandidate {
			c, ok := r.Candidate[path]
			if !ok {
				continue
			}
			expected = c
		}
		current, e := readConfig(path)
		if e != nil {
			return e
		}
		if current.Content != expected {
			return fmt.Errorf("配置已被其他操作修改：%s。请重新检测，不会覆盖现有更改", path)
		}
	}
	if expectedCandidate {
		return nil
	}
	for _, include := range r.Includes {
		matches, e := includeMatches(include.Pattern)
		if e != nil {
			return e
		}
		if strings.Join(matches, "\n") != strings.Join(include.Matches, "\n") {
			return errors.New("include 文件集合已变化，请重新检测")
		}
	}
	return nil
}
func (m *Manager) test(ctx context.Context, r *record, root string) error {
	output, e := m.opts.Run(ctx, r.Binary, "-t", "-p", r.Prefix, "-c", root)
	if e != nil {
		return fmt.Errorf("Nginx 配置校验失败：%s", strings.TrimSpace(output))
	}
	return nil
}
func (m *Manager) check(ctx context.Context, r *record) error {
	if r.Plan.State != "prepared" && r.Plan.State != "checked" {
		return errors.New("当前计划不能重复检查，请重新生成")
	}
	if time.Since(r.Plan.UpdatedAt) > 15*time.Minute {
		m.stop(r)
		r.Plan.State = "expired"
		return errors.New("接入计划已过期，请重新生成")
	}
	r.Plan.State = "prepared"
	r.Plan.Error = ""
	r.Plan.Checks = nil
	if !r.observe.Load() && m.protectionState() == "no_rules" {
		r.Plan.Checks = append(r.Plan.Checks, Check{"protection", "Edge 防护规则", "failed", "尚无有效规则，请先在规则管理中发布并等待节点加载"})
		return errors.New("未加载有效防护规则，不能上线新网站")
	}
	detail := "内存策略已加载，断连后继续执行；命中结果由 Edge 上报"
	if m.opts.Protection.LocalSecVecEnforcement() {
		detail = "SecVec 已加载，回源前拦截高可信攻击"
	}
	if r.observe.Load() {
		detail = "仅观察，检测命中只记录，正文仅采样前 64 KiB"
	}
	if r.Plan.Observation == "nginx-log" {
		detail = "保留 Nginx 原有 TLS 客户端认证与路由；异步观察请求元数据和真实响应状态，不采集正文，不经过 Edge 代理"
	}
	r.Plan.Checks = append(r.Plan.Checks, Check{"protection", "Edge 防护规则", "passed", detail})
	if e := r.unchanged(false); e != nil {
		return e
	}
	r.Plan.Checks = append(r.Plan.Checks, Check{"source", "原配置一致性", "passed", "域名的所有入口及完整 include 快照未变化"})
	root, e := r.snapshot(filepath.Join(m.directory(r), "candidate"))
	if e != nil {
		return e
	}
	if e = m.test(ctx, r, root); e != nil {
		r.Plan.Checks = append(r.Plan.Checks, Check{"nginx", "Nginx 完整配置", "failed", e.Error()})
		return e
	}
	r.Plan.Checks = append(r.Plan.Checks, Check{"nginx", "Nginx 完整配置", "passed", "本机 nginx -t 已通过，生产配置尚未切换"})
	if e = m.reserveOrigins(r); e != nil {
		return e
	}
	if e = m.start(r); e != nil {
		return e
	}
	r.Plan.Checks = append(r.Plan.Checks, Check{"edge", "Edge 本机端口", "passed", fmt.Sprintf("127.0.0.1:%d 已启动，仅接收本机 Nginx 流量", r.Plan.EdgePort)})
	r.Plan.State = "checked"
	return m.save(r)
}
func (m *Manager) reload(ctx context.Context, r *record) error {
	if e := m.confirmProcess(ctx, r); e != nil {
		return e
	}
	output, e := m.opts.Run(ctx, r.Binary, "-s", "reload", "-p", r.Prefix, "-c", r.Root)
	if e != nil {
		return fmt.Errorf("Nginx 重载失败：%s", strings.TrimSpace(output))
	}
	return nil
}
func (m *Manager) activate(ctx context.Context, r *record) error {
	if r.Plan.State == "active" {
		return nil
	}
	if r.Plan.State != "checked" {
		return errors.New("请先完成配置校验")
	}
	if !r.observe.Load() && m.protectionState() == "no_rules" {
		return errors.New("防护规则已撤回或到期，请加载有效规则后再上线")
	}
	if e := r.unchanged(false); e != nil {
		r.Plan.State = "prepared"
		r.Plan.Checks = nil
		return e
	}
	if e := m.start(r); e != nil {
		return e
	}
	if e := m.confirmProcess(ctx, r); e != nil {
		return e
	}
	// Persist intent before touching any live configuration. Recovery restores a
	// partially applied transaction after a crash, without overwriting drift.
	r.Plan.State = "activating"
	r.Plan.Error = ""
	if e := m.save(r); e != nil {
		return e
	}
	var failure error
	for _, file := range r.Plan.Files {
		if e := writeConfig(file.Path, file.Content, r.Original[file.Path].Mode); e != nil {
			failure = e
			break
		}
	}
	if failure == nil {
		failure = m.test(ctx, r, r.Root)
	}
	for _, l := range r.reservations {
		_ = l.Close()
	}
	r.reservations = nil
	if failure == nil {
		failure = m.reload(ctx, r)
	}
	if failure == nil {
		failure = m.verify(ctx, r)
	}
	if failure != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if e := m.restore(cleanup, r); e != nil {
			r.Plan.State = "recovery_required"
			return errors.Join(failure, fmt.Errorf("自动恢复未完成：%w", e))
		}
		r.Plan.State = "rolled_back"
		m.invalidateInventory()
		m.stop(r)
		return fmt.Errorf("上线验证失败，已恢复原配置：%w", failure)
	}
	r.Plan.State = "active"
	m.invalidateInventory()
	detail := "所有入口均已通过 Nginx → Edge → 原网站回源验证"
	if r.Plan.Observation == "nginx-log" {
		detail = "全部入口的请求日志已到达本机观察器；原有认证、响应与路由继续由 Nginx 执行"
	}
	r.Plan.Checks = append(r.Plan.Checks, Check{"traffic", "HTTP / HTTPS 入口", "passed", detail})
	return m.save(r)
}
func (m *Manager) restore(ctx context.Context, r *record) error {
	// A crashed write may have applied only part of the candidate. Accept either
	// exact original or exact candidate per file, never unrelated operator edits.
	for path, candidate := range r.Candidate {
		current, e := readConfig(path)
		if e != nil {
			return e
		}
		if current.Content != candidate && current.Content != r.Original[path].Content {
			return fmt.Errorf("%s 存在外部更改，保留现场并停止自动恢复", path)
		}
	}
	for path := range r.Candidate {
		f := r.Original[path]
		if e := writeConfig(path, f.Content, f.Mode); e != nil {
			return e
		}
	}
	if e := m.test(ctx, r, r.Root); e != nil {
		return e
	}
	if e := m.reload(ctx, r); e != nil {
		return e
	}
	return m.verifyOriginal(ctx, r)
}
func (m *Manager) rollback(ctx context.Context, r *record) error {
	if r.Plan.State == "rolled_back" {
		return nil
	}
	if r.Plan.State == "prepared" || r.Plan.State == "checked" {
		m.stop(r)
		r.Plan.State = "rolled_back"
		r.Plan.Error = ""
		return m.save(r)
	}
	if r.Plan.State != "active" && r.Plan.State != "recovery_required" {
		return errors.New("当前状态不能恢复")
	}
	for _, peer := range m.plans {
		if peer.Plan.State != "active" && peer.Plan.State != "recovery_required" && peer.Plan.State != "prepared" && peer.Plan.State != "checked" {
			continue
		}
		for _, dependency := range peer.DependsOn {
			if dependency == r.Plan.ID {
				return fmt.Errorf("配置文件还承载 %s，请先恢复或取消该网站，再恢复 %s", peer.Plan.Domain, r.Plan.Domain)
			}
		}
	}
	if r.Plan.State == "active" {
		if e := m.activeUnchanged(r); e != nil {
			return e
		}
	}
	r.Plan.State = "rolling_back"
	if e := m.save(r); e != nil {
		return e
	}
	if e := m.restore(ctx, r); e != nil {
		r.Plan.State = "recovery_required"
		return e
	}
	m.stop(r)
	m.invalidateInventory()
	r.Plan.State = "rolled_back"
	r.Plan.Error = ""
	return m.save(r)
}

// Confirm that nginx -s will target the very instance observed for this root.
// A different PID/prefix cannot silently reload an unrelated Nginx service.
func (m *Manager) confirmProcess(ctx context.Context, r *record) error {
	info, e := os.Stat(r.PIDFile)
	if e != nil || info.Size() > 128 {
		return errors.New("Nginx PID 文件不可用，不能确认重载目标")
	}
	data, e := os.ReadFile(r.PIDFile)
	if e != nil {
		return e
	}
	pid, e := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 32)
	if e != nil || pid <= 0 {
		return errors.New("Nginx PID 无效")
	}
	if m.opts.Inventory == nil {
		return errors.New("缺少本机 Nginx 进程证据")
	}
	report, e := m.opts.Inventory.LocalReport(ctx)
	if e != nil {
		return e
	}
	for _, server := range report.Servers {
		root, e := realPath(server.ConfigPath)
		if e != nil || root != r.Root || server.Engine != "nginx" {
			continue
		}
		for _, process := range server.Processes {
			if int64(process.PID) == pid {
				executable, e := realPath(process.Executable)
				binary, be := realPath(r.Binary)
				if e != nil || be != nil || executable != binary {
					return errors.New("Nginx 重载目标程序与检测不一致")
				}
				r.MasterPID = int32(pid)
				return nil
			}
		}
	}
	return errors.New("Nginx PID 与本次检测实例不一致，请重新检测，未执行重载")
}

func (m *Manager) invalidateInventory() {
	if source, ok := m.opts.Inventory.(interface{ Invalidate() }); ok {
		source.Invalidate()
	}
}
