package discovery

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

func attachProcesses(l *loader, r *Report, snapshot Snapshot, inputs []ConfigInput, auto bool) []ConfigInput {
	byPID := map[int32]Process{}
	listeners := map[int32]bool{}
	isolatedRoots := map[int32]bool{}
	for _, s := range snapshot.Services {
		if s.PID > 0 && (s.RootDirectory != "" && s.RootDirectory != "/" || s.RootImage != "") {
			isolatedRoots[s.PID] = true
		}
	}
	for _, p := range snapshot.Processes {
		byPID[p.PID] = p
	}
	for _, b := range snapshot.Listeners {
		listeners[b.PID] = true
	}
	for _, p := range snapshot.Processes {
		engine := serverEngine(p)
		if engine == "" {
			if !listeners[p.PID] {
				continue
			}
			engine = "unknown"
		}
		master := p
		seen := map[int32]bool{p.PID: true}
		for {
			parent, ok := byPID[master.ParentPID]
			if !ok || seen[parent.PID] || serverEngine(parent) != engine {
				break
			}
			master = parent
			seen[parent.PID] = true
		}
		info := engineInfo(engine)
		if isolatedRoots[master.PID] {
			addUnlocatedServer(r, engine, master.PID, p)
			r.Findings = append(r.Findings, Finding{Code: "config_namespace_unresolved", Severity: "warning", Message: "Service uses an isolated filesystem root; host paths cannot prove its effective configuration."})
			continue
		}
		if info.ConfigSupport == "runtime" || info.ConfigSupport == "listener" {
			addUnlocatedServer(r, engine, master.PID, p)
			continue
		}
		if _, ambiguous := resolvedStartupArgs(master); ambiguous {
			addUnlocatedServer(r, engine, master.PID, p)
			r.Findings = append(r.Findings, Finding{Code: "config_path_ambiguous", Severity: "warning", Message: fmt.Sprintf("PID %d has multiple existing paths matching its rewritten process title; configuration ownership is unknown.", master.PID)})
			continue
		}
		name, prefix := processConfig(master)
		if name == "" {
			flag := configFlag(engine)
			explicit := ""
			if flag != "" {
				if len(flag) > 2 {
					explicit = longArgument(startupArgs(master), flag)
				} else {
					explicit = argument(startupArgs(master), flag)
				}
			}
			if explicit != "" {
				r.Findings = append(r.Findings, Finding{Code: "config_prefix_unknown", Severity: "warning", Message: fmt.Sprintf("PID %d has a relative config path but its startup prefix is unknown; supply an absolute path.", master.PID)})
				addUnlocatedServer(r, engine, master.PID, p)
				continue
			}
			var candidates []string
			for filename, e := range configNames {
				if e != engine {
					continue
				}
				if engine == "caddy" && filename == "caddyfile" {
					filename = "Caddyfile"
				}
				if prefix != "" {
					candidates = append(candidates, filepath.Join(prefix, "conf", filename))
				}
				if master.Executable != "" {
					dir := filepath.Dir(master.Executable)
					candidates = append(candidates, filepath.Join(dir, filename), filepath.Join(dir, "conf", filename), filepath.Join(filepath.Dir(dir), "conf", filename))
				}
			}
			sort.Strings(candidates)
			for _, path := range candidates {
				if stat, e := os.Stat(path); e == nil && stat.Mode().IsRegular() {
					name = path
					break
				}
			}
			if name == "" && auto {
				var matching []string
				for _, input := range inputs {
					if input.Engine == engine {
						found := false
						for _, v := range matching {
							found = found || v == input.Path
						}
						if !found {
							matching = append(matching, input.Path)
						}
					}
				}
				if len(matching) == 1 {
					name = matching[0]
				}
			}
			if name != "" {
				r.Findings = append(r.Findings, Finding{Code: "config_path_inferred", Severity: "info", Message: fmt.Sprintf("Configuration for PID %d is inferred from installation layout; loaded revision is unknown.", master.PID), Source: Source{name, 1}})
			}
		}
		matched := false
		for i := range inputs {
			a, _ := l.resolve(inputs[i].Path, "")
			b, _ := l.resolve(name, "")
			if name != "" && inputs[i].Engine == engine && a == b {
				inputs[i].Processes = append(inputs[i].Processes, p)
				if inputs[i].Prefix == "" {
					inputs[i].Prefix = prefix
				}
				matched = true
				break
			}
		}
		if !matched {
			if auto && name != "" {
				inputs = append(inputs, ConfigInput{Engine: engine, Path: name, Prefix: prefix, Processes: []Process{p}})
			} else {
				addUnlocatedServer(r, engine, master.PID, p)
				if info.ConfigSupport == "static-sites" && auto {
					r.Findings = append(r.Findings, Finding{Code: "config_not_located", Severity: "warning", Message: fmt.Sprintf("Observed %s PID %d, but its configuration could not be located unambiguously.", engine, master.PID)})
				}
			}
		}
	}
	// A listener whose owner could not be read must not disappear.
	for pid := range listeners {
		if _, ok := byPID[pid]; !ok {
			r.Servers = append(r.Servers, Server{ID: stableID("unknown-owner", strconv.Itoa(int(pid))), Engine: "unknown", Category: "unclassified", Detection: "listener", State: "listener_observed", Processes: []Process{{PID: pid}}, ConfigFiles: []ConfigFile{}})
		}
	}
	return inputs
}

func addUnlocatedServer(r *Report, engine string, masterPID int32, p Process) {
	id := stableID(engine, strconv.Itoa(int(masterPID)))
	for i := range r.Servers {
		if r.Servers[i].ID == id {
			r.Servers[i].Processes = append(r.Servers[i].Processes, p)
			return
		}
	}
	state := "process_observed"
	if engineInfo(engine).ConfigSupport == "static-sites" {
		state = "config_unavailable"
	}
	for _, l := range r.Listeners {
		if l.PID == p.PID {
			state = "listener_observed"
			break
		}
	}
	r.Servers = append(r.Servers, Server{ID: id, Engine: engine, Processes: []Process{p}, ConfigFiles: []ConfigFile{}, State: state, Category: engineInfo(engine).Category, Detection: "process"})
}

func mergeInputs(l *loader, inputs []ConfigInput) []ConfigInput {
	var out []ConfigInput
	seen := map[string]int{}
	for _, input := range inputs {
		name, err := l.resolve(input.Path, "")
		if err != nil {
			out = append(out, input)
			continue
		}
		if real, e := l.checked(name); e == nil {
			name = real
		}
		key := input.Engine + ":" + name
		if i, ok := seen[key]; ok {
			pids := map[int32]bool{}
			for _, p := range out[i].Processes {
				pids[p.PID] = true
			}
			for _, p := range input.Processes {
				if !pids[p.PID] {
					out[i].Processes = append(out[i].Processes, p)
					pids[p.PID] = true
				}
			}
			if out[i].Prefix == "" {
				out[i].Prefix = input.Prefix
			}
		} else {
			seen[key] = len(out)
			out = append(out, input)
		}
	}
	return out
}
