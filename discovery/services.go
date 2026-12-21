package discovery

import (
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Manager-resolved arguments are kept private; only a located configuration
// path is exported. Unknown environment/specifier expansion stays unresolved.
func serviceConfig(s Service) (string, string) {
	if s.RootDirectory != "" && s.RootDirectory != "/" || s.RootImage != "" {
		return "", ""
	}
	if s.Manager == "systemd" || s.Manager == "systemd-file" {
		flag := configFlag(s.Engine)
		raw := ""
		if len(flag) == 2 {
			raw = argument(s.Args, flag)
		} else if flag != "" {
			raw = longArgument(s.Args, flag)
		}
		prefix := ""
		switch s.Engine {
		case "nginx":
			prefix = argument(s.Args, "-p")
		case "apache":
			prefix = argument(s.Args, "-d")
		}
		if raw != "" && !strings.ContainsAny(raw, "$%") {
			if path.IsAbs(raw) {
				return path.Clean(raw), prefix
			}
			if path.IsAbs(prefix) && !strings.ContainsAny(prefix, "$%") {
				return path.Join(prefix, raw), prefix
			}
			if s.Engine != "nginx" && s.Engine != "apache" && path.IsAbs(s.WorkingDirectory) {
				return path.Join(s.WorkingDirectory, raw), prefix
			}
		}
	}
	p := Process{Executable: s.Executable, Args: s.Args}
	name, prefix := processConfig(p)
	if strings.ContainsAny(name, "$%") {
		return "", prefix
	}
	if name != "" {
		return name, prefix
	}
	if s.Engine == "caddy" || s.Engine == "traefik" || s.Engine == "envoy" || s.Engine == "haproxy" {
		flag := configFlag(s.Engine)
		raw := longArgument(s.Args, flag)
		if len(flag) == 2 {
			raw = argument(s.Args, flag)
		}
		if raw != "" && !strings.ContainsAny(raw, "$%") && !filepath.IsAbs(raw) && filepath.IsAbs(s.WorkingDirectory) {
			return filepath.Join(s.WorkingDirectory, raw), prefix
		}
	}
	return "", prefix
}

func parseSystemdShow(data string) []Service {
	var out []Service
	for _, block := range strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n\n") {
		s := Service{Manager: "systemd", State: "unknown"}
		for _, line := range strings.Split(block, "\n") {
			key, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch key {
			case "Id":
				s.Name = v
			case "MainPID":
				pid, _ := strconv.ParseInt(v, 10, 32)
				s.PID = int32(pid)
			case "ActiveState":
				s.State = v
			case "UnitFileState":
				s.StartMode = v
			case "FragmentPath":
				s.Source = Source{v, 1}
			case "ExecStart":
				if pos := strings.Index(v, "path="); pos >= 0 {
					exe := strings.SplitN(v[pos+5:], " ;", 2)[0]
					s.Executable = strings.TrimSpace(exe)
				}
			}
		}
		if s.Name != "" {
			s.Engine = serverEngine(Process{Executable: s.Executable})
			out = append(out, s)
		}
	}
	return out
}

func parseLaunchctl(data string) []Service {
	var out []Service
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] == "PID" {
			continue
		}
		pid, _ := strconv.ParseInt(f[0], 10, 32)
		s := Service{Name: f[2], PID: int32(pid), Manager: "launchd", State: "loaded"}
		if s.PID > 0 {
			s.State = "running"
		}
		out = append(out, s)
	}
	return out
}

// Service files remain candidates: drop-ins, EnvironmentFile, templates and
// shell wrappers are not executed or mistaken for effective loaded state.
func inspectServiceArtifacts(l *loader, artifacts []Artifact) ([]Service, []ConfigInput) {
	var services []Service
	var inputs []ConfigInput
	for _, a := range artifacts {
		if a.Kind != "systemd-unit" {
			continue
		}
		name, err := l.resolve(a.Path, "")
		if err != nil {
			continue
		}
		data, real, err := l.read(name, 0)
		if err != nil {
			l.issue("service_file_read", "warning", err.Error(), Source{a.Path, 1})
			continue
		}
		delete(l.stack, real)
		s := parseSystemdUnitFile(l, data, Source{a.Path, 1})
		s.Name = filepath.Base(a.Path)
		if s.Engine != "" {
			services = append(services, s)
			if path, prefix := serviceConfig(s); path != "" {
				inputs = append(inputs, ConfigInput{Engine: s.Engine, Path: path, Prefix: prefix})
			}
		}
	}
	return services, inputs
}
