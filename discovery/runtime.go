package discovery

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/discovery/procguard"
	gopsnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// HostCollector uses the same portable OS primitives as Yak hids.PS/Netstat,
// with the caller's context and without collecting command lines for unrelated
// applications. No server executable or Yak script is executed.
type HostCollector struct {
	NoServices   bool
	NoContainers bool
}

func (h HostCollector) Collect(ctx context.Context) (Snapshot, error) {
	s := Snapshot{Complete: true}
	s.ServicesState = "disabled"
	s.ContainersState = "disabled"
	connections, err := gopsnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		s.Complete = false
		s.Findings = append(s.Findings, Finding{Code: "listeners_unavailable", Severity: "warning", Message: "Cannot enumerate TCP listeners: " + err.Error()})
	}
	for _, c := range connections {
		if c.Status == "LISTEN" {
			s.Listeners = append(s.Listeners, Listener{Address: c.Laddr.IP, Port: int(c.Laddr.Port), PID: c.Pid, Exposure: exposure(c.Laddr.IP), Probe: Probe{State: "not_probed"}})
		}
	}
	processes, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return s, err
	}
	unreadable := 0
	listenerPIDs := map[int32]bool{}
	goExecutables := map[string]bool{}
	for _, l := range s.Listeners {
		listenerPIDs[l.PID] = true
	}
	for _, p := range processes {
		if err := ctx.Err(); err != nil {
			return s, err
		}
		name, err := p.NameWithContext(ctx)
		if err != nil {
			unreadable++
			continue
		}
		item := Process{PID: p.Pid, Name: name}
		if serverEngine(item) != "" || listenerPIDs[p.Pid] {
			// Parent relationships are only used to associate server workers
			// with their masters. On Windows Ppid creates a process snapshot;
			// querying it for every unrelated desktop process is quadratic.
			item.ParentPID, _ = p.PpidWithContext(ctx)
			item.Executable, _ = procguard.Read(ctx, p.ExeWithContext)
			item.Args, _ = p.CmdlineSliceWithContext(ctx)
			item.WorkingDirectory, _ = procguard.Read(ctx, p.CwdWithContext)
			if listenerPIDs[p.Pid] && serverEngine(item) == "" && item.Executable != "" {
				isGo, seen := goExecutables[item.Executable]
				if !seen && len(goExecutables) < 64 {
					if stat, err := os.Stat(item.Executable); err == nil && stat.Mode().IsRegular() && stat.Size() <= 256<<20 {
						info, err := buildinfo.ReadFile(item.Executable)
						isGo = err == nil && info.GoVersion != ""
					}
					goExecutables[item.Executable] = isGo
				}
				if isGo {
					item.DetectedEngine = "go"
				}
			}
			if len(item.Args) == 0 {
				s.Complete = false
				s.Findings = append(s.Findings, Finding{Code: "process_arguments_unavailable", Severity: "warning", Message: fmt.Sprintf("Cannot read startup arguments for %s (PID %d); configuration location may be incomplete.", name, p.Pid)})
			}
		}
		s.Processes = append(s.Processes, item)
	}
	if unreadable > 0 {
		s.Complete = false
		s.Findings = append(s.Findings, Finding{Code: "processes_partial", Severity: "warning", Message: fmt.Sprintf("%d process names were unreadable or exited during discovery.", unreadable)})
	}
	if !h.NoServices {
		var findings []Finding
		s.Services, s.ServicesState, findings = collectServices(ctx)
		s.Findings = append(s.Findings, findings...)
		byPID := map[int32]Process{}
		for _, p := range s.Processes {
			byPID[p.PID] = p
		}
		for i := range s.Services {
			item := &s.Services[i]
			if item.ConfigPath == "" {
				item.ConfigPath, item.ConfigPrefix = serviceConfig(*item)
			}
			if p, ok := byPID[item.PID]; ok && item.PID > 0 {
				if item.Engine == "" {
					item.Engine = serverEngine(p)
				}
				if item.Executable == "" {
					item.Executable = p.Executable
				}
				item.RunningConfigPath, _ = processConfig(p)
				if item.RunningConfigPath != "" && item.ConfigPath != "" {
					item.ConfigurationState = "in_sync"
					if filepath.Clean(item.RunningConfigPath) != filepath.Clean(item.ConfigPath) {
						item.ConfigurationState = "pending_restart"
					}
				}
			} else if item.PID == 0 && item.ConfigPath != "" {
				item.ConfigurationState = "not_running"
			}
		}
	}
	if !h.NoContainers {
		var findings []Finding
		s.Containers, s.ContainersState, findings = collectContainers(ctx)
		s.Findings = append(s.Findings, findings...)
	}
	return s, nil
}

func executableBase(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	return strings.TrimSuffix(strings.ToLower(filepath.Base(name)), ".exe")
}

func serverEngine(p Process) string {
	return identifyProcess(p)
}

func exposure(address string) string {
	ip := net.ParseIP(address)
	if ip != nil && ip.IsLoopback() {
		return "loopback"
	}
	if ip != nil && ip.IsUnspecified() {
		return "all_interfaces"
	}
	return "interface"
}

func startupArgs(p Process) []string {
	args, _ := resolvedStartupArgs(p)
	return args
}

// StartupArguments resolves the observed local command, including Nginx's
// rewritten title. Arguments remain private to Edge and are never serialized.
func StartupArguments(p Process) []string { return startupArgs(p) }

func resolvedStartupArgs(p Process) ([]string, bool) {
	args := p.Args
	// Nginx replaces argv with a process title. Darwin may append auxiliary
	// executable metadata after argv[0]; it is not part of the startup command.
	if len(args) > 0 && strings.HasPrefix(args[0], "nginx: master process ") {
		parsed, err := apacheWords(strings.TrimPrefix(args[0], "nginx: master process "))
		if err == nil {
			// Nginx joins original argv into its process title without retaining
			// quotes. A real -c path containing spaces therefore needs bounded,
			// filesystem-verified reconstruction; splitting on spaces loses it.
			return recoverNginxTitlePaths(parsed)
		}
	}
	return args, false
}

func recoverNginxTitlePaths(args []string) ([]string, bool) {
	result := append([]string{}, args...)
	for _, flag := range []string{"-p", "-c"} {
		for i := 0; i < len(result); i++ {
			start := i + 1
			first := ""
			if result[i] == flag {
				if start >= len(result) {
					continue
				}
				first = result[start]
			} else if strings.HasPrefix(result[i], flag) && len(result[i]) > len(flag) {
				start = i
				first = strings.TrimPrefix(result[i], flag)
			} else {
				continue
			}
			if !filepath.IsAbs(first) {
				base := argument(result, "-p")
				if flag != "-c" || !filepath.IsAbs(base) {
					continue
				}
				first = filepath.Join(base, first)
			}
			var matches []struct {
				path string
				end  int
			}
			candidate := first
			for end := start + 1; end <= len(result) && end <= start+12; end++ {
				if end > start+1 {
					part := result[end-1]
					if strings.HasPrefix(part, "-") {
						break
					}
					candidate += " " + part
				}
				if len(candidate) > 4096 {
					break
				}
				info, err := os.Stat(candidate)
				if err == nil && ((flag == "-c" && info.Mode().IsRegular()) || (flag == "-p" && info.IsDir())) {
					matches = append(matches, struct {
						path string
						end  int
					}{candidate, end})
				}
			}
			if len(matches) > 1 {
				return nil, true
			}
			if len(matches) == 1 {
				m := matches[0]
				next := append([]string{}, result[:i]...)
				next = append(next, flag, m.path)
				next = append(next, result[m.end:]...)
				result = next
			}
			break
		}
	}
	return result, false
}

func argument(args []string, flag string) string {
	for i, arg := range args {
		if arg == flag && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(arg, flag) && len(arg) > len(flag) {
			return strings.TrimPrefix(arg[len(flag):], "=")
		}
	}
	return ""
}

func processConfig(p Process) (name, prefix string) {
	args := startupArgs(p)
	engine := serverEngine(p)
	if engine == "nginx" || engine == "angie" {
		name, prefix = argument(args, "-c"), argument(args, "-p")
	} else if engine == "apache" {
		name, prefix = argument(args, "-f"), argument(args, "-d")
	} else if engine == "tomcat" {
		prefix = longArgument(args, "-Dcatalina.base")
		if prefix == "" {
			prefix = longArgument(args, "-Dcatalina.home")
		}
		if filepath.IsAbs(prefix) {
			name = filepath.Join(prefix, "conf", "server.xml")
		}
	} else if flag := configFlag(engine); flag != "" {
		if strings.HasPrefix(flag, "--") || strings.HasPrefix(flag, "/") {
			name = longArgument(args, flag)
		} else {
			name = argument(args, flag)
		}
	}
	if prefix != "" && !filepath.IsAbs(prefix) {
		// A daemon may have chdir'd since startup. Its present cwd is not
		// reliable evidence of the startup prefix.
		return "", ""
	}
	if name != "" && !filepath.IsAbs(name) {
		base := prefix
		if base == "" {
			return "", prefix
		}
		name = filepath.Join(base, name)
	}
	return name, prefix
}

func correlate(report *Report, snapshot Snapshot) {
	processNames := map[int32]string{}
	for _, p := range snapshot.Processes {
		processNames[p.PID] = p.Name
	}
	for i := range report.Listeners {
		l := &report.Listeners[i]
		l.Process = processNames[l.PID]
		l.Exposure = exposure(l.Address)
		if l.Probe.State == "" {
			l.Probe.State = "not_probed"
		}
	}
	servers := map[string]map[int32]bool{}
	type ownerPort struct {
		pid  int32
		port int
	}
	listenersByPort := map[ownerPort][]Listener{}
	for _, listener := range report.Listeners {
		key := ownerPort{listener.PID, listener.Port}
		listenersByPort[key] = append(listenersByPort[key], listener)
	}
	for _, s := range report.Servers {
		pids := map[int32]bool{}
		for _, p := range s.Processes {
			pids[p.PID] = true
		}
		servers[s.ID] = pids
	}
	for i := range report.Sites {
		s := &report.Sites[i]
		conditional := len(s.Conditions) > 0
		if conditional {
			s.Runtime = "conditional"
		} else if report.RuntimeCollected {
			s.Runtime = "not_observed"
		}
		pids := servers[s.ServerID]
		for _, binding := range s.Bindings {
			for pid := range pids {
				for _, listener := range listenersByPort[ownerPort{pid, binding.Port}] {
					if !pids[listener.PID] || listener.PID == 0 || binding.Transport == "udp" || binding.Port != listener.Port || binding.Socket != "" || !bindingMatchesAddress(binding, listener.Address) {
						continue
					}
					if !conditional {
						s.Runtime = "listener_observed"
					}
					found := false
					for _, pid := range s.ObservedPIDs {
						found = found || pid == listener.PID
					}
					if !found {
						s.ObservedPIDs = append(s.ObservedPIDs, listener.PID)
					}
				}
			}
		}
		sort.Slice(s.ObservedPIDs, func(i, j int) bool { return s.ObservedPIDs[i] < s.ObservedPIDs[j] })
	}
}

func genericWildcard(address string) bool {
	if address == "" || address == "*" || address == "_default_" {
		return true
	}
	if _, err := strconv.Atoi(address); err == nil {
		return true
	}
	return strings.HasPrefix(address, ":") && !strings.HasPrefix(address, "::") || strings.HasPrefix(address, "*:") || strings.HasPrefix(address, "_default_:")
}

func bindingMatchesAddress(binding Binding, observed string) bool {
	if binding.AnyAddressFamily {
		a, b := net.ParseIP(binding.Address), net.ParseIP(observed)
		if a != nil && a.IsUnspecified() && b != nil {
			return true
		}
	}
	return sameBindingAddress(binding.Address, observed)
}

func sameBindingAddress(configured, observed string) bool {
	a, b := net.ParseIP(configured), net.ParseIP(observed)
	if a == nil || b == nil {
		return configured == observed
	}
	if a.IsUnspecified() || b.IsUnspecified() {
		return (a.To4() != nil) == (b.To4() != nil)
	}
	return a.Equal(b)
}
