//go:build !windows

package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
)

const systemdDestination = "org.freedesktop.systemd1"
const systemdManager = systemdDestination + ".Manager."

type systemdUnit struct {
	Name, Description, LoadState, ActiveState, SubState, Following string
	Path                                                           dbus.ObjectPath
	JobID                                                          uint32
	JobType                                                        string
	JobPath                                                        dbus.ObjectPath
}
type systemdUnitFile struct{ Path, State string }
type systemdExec struct {
	Path                                                       string
	Args                                                       []string
	IgnoreFailure                                              bool
	StartRealtime, StartMonotonic, StopRealtime, StopMonotonic uint64
	PID                                                        uint32
	Code, Status                                               int32
}

// Only the fixed local system bus is contacted. Caller-controlled DBUS_* env
// addresses are ignored; dial, authentication and every call share a deadline.
func systemdConnection(ctx context.Context) (*dbus.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", "/run/dbus/system_bus_socket")
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	conn, err := dbus.NewConn(raw, dbus.WithContext(ctx))
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err = conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err == nil {
		err = conn.Hello()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func collectSystemd(ctx context.Context) ([]Service, string, []Finding) {
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return nil, "unavailable", []Finding{{Code: "services_unavailable", Severity: "warning", Message: "systemd is not running in this namespace."}}
	}
	conn, err := systemdConnection(ctx)
	if err != nil {
		return nil, "partial", []Finding{{Code: "services_partial", Severity: "warning", Message: "Cannot connect to the local systemd D-Bus interface."}}
	}
	defer conn.Close()
	manager := conn.Object(systemdDestination, "/org/freedesktop/systemd1")
	var units []systemdUnit
	if err = manager.CallWithContext(ctx, systemdManager+"ListUnits", 0).Store(&units); err != nil {
		return nil, "partial", []Finding{{Code: "services_partial", Severity: "warning", Message: "Cannot enumerate systemd units."}}
	}
	var files []systemdUnitFile
	fileErr := manager.CallWithContext(ctx, systemdManager+"ListUnitFiles", 0).Store(&files)
	byName := map[string]systemdUnit{}
	fileStates := map[string]string{}
	filePaths := map[string]string{}
	for _, u := range units {
		if strings.HasSuffix(u.Name, ".service") {
			byName[u.Name] = u
		}
	}
	for _, f := range files {
		name := filepath.Base(f.Path)
		// Uninstantiated templates have no single effective ExecStart. Keep their
		// file identity, but never invent an instance or expand its specifiers.
		if !strings.HasSuffix(name, ".service") {
			continue
		}
		fileStates[name] = f.State
		filePaths[name] = f.Path
		if _, ok := byName[name]; !ok {
			byName[name] = systemdUnit{Name: name}
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	state := "complete"
	var findings []Finding
	if fileErr != nil {
		state = "partial"
		findings = append(findings, Finding{Code: "services_partial", Severity: "warning", Message: "Installed systemd unit files could not be enumerated."})
	}
	if len(names) > 2048 {
		names = names[:2048]
		state = "partial"
		findings = append(findings, Finding{Code: "service_limit", Severity: "warning", Message: "systemd unit limit (2048) reached."})
	}
	items := make([]Service, len(names))
	errs := make([]error, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				u := byName[names[i]]
				items[i], errs[i] = readSystemdUnit(ctx, conn, u, fileStates[u.Name])
				if items[i].Source.File == "" {
					items[i].Source = Source{File: filePaths[u.Name], Line: 1}
				}
			}
		}()
	}
	scheduled := 0
	for i := range names {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
		scheduled++
	}
	close(jobs)
	wg.Wait()
	items = items[:scheduled]
	errs = errs[:scheduled]
	for i, err := range errs {
		if err != nil {
			state = "partial"
			findings = append(findings, Finding{Code: "service_partial", Severity: "warning", Message: fmt.Sprintf("Effective properties for %s could not be fully observed.", items[i].Name), Source: items[i].Source})
		}
	}
	if ctx.Err() != nil {
		state = "partial"
		findings = append(findings, Finding{Code: "services_timeout", Severity: "warning", Message: "Service inventory reached its deadline; results cover only the recorded units."})
	}
	for _, s := range items {
		if s.NeedDaemonReload {
			findings = append(findings, Finding{Code: "unit_reload_required", Severity: "warning", Message: "The unit file changed on disk; reported properties are the manager's loaded revision.", Source: s.Source})
		}
		if s.ObservationState == "changed_during_collection" {
			state = "partial"
			findings = append(findings, Finding{Code: "service_changed", Severity: "warning", Message: "Service state changed while collecting its properties.", Source: s.Source})
		}
	}
	return items, state, findings
}

func systemdProperty(ctx context.Context, obj dbus.BusObject, iface, key string, dest any) error {
	var v dbus.Variant
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, systemdDestination+"."+iface, key).Store(&v); err != nil {
		return err
	}
	return dbus.Store([]interface{}{v.Value()}, dest)
}
func readSystemdUnit(ctx context.Context, conn *dbus.Conn, u systemdUnit, fileState string) (Service, error) {
	s := Service{Name: u.Name, Manager: "systemd", State: "unknown", StartMode: fileState, ObservationState: "not_checked"}
	if u.ActiveState != "" {
		s.State, s.SubState, s.LoadState = u.ActiveState, u.SubState, u.LoadState
	}
	if strings.HasSuffix(u.Name, "@.service") || fileState == "masked" || fileState == "masked-runtime" {
		s.LoadState = "not_loaded"
		if strings.HasPrefix(fileState, "masked") {
			s.LoadState = "masked"
		}
		s.ConfigurationState = "unresolved"
		return s, nil
	}
	if u.Path == "" {
		// LoadUnit only loads the definition into PID 1's cache. It does NOT start,
		// enable, reload, restart or execute the unit. This also observes stopped,
		// garbage-collected custom units with their manager-resolved drop-ins.
		if err := conn.Object(systemdDestination, "/org/freedesktop/systemd1").CallWithContext(ctx, systemdManager+"LoadUnit", 0, u.Name).Store(&u.Path); err != nil {
			s.LoadState = "not_loaded"
			return s, err
		}
	}
	obj := conn.Object(systemdDestination, u.Path)
	var pid uint32
	var commands []systemdExec
	errPID := systemdProperty(ctx, obj, "Service", "MainPID", &pid)
	errExec := systemdProperty(ctx, obj, "Service", "ExecStart", &commands)
	if pid <= 2147483647 {
		s.PID = int32(pid)
	}
	if len(commands) == 1 {
		s.Executable = commands[0].Path
		s.Args = commands[0].Args
		s.Engine = serverEngine(Process{Executable: s.Executable, Args: s.Args})
	} else if len(commands) > 1 {
		s.ConfigurationState = "multiple_commands"
	}
	// Most units are OS housekeeping, not server entry points. Keep their
	// observed identity/state/PID, but do not make eight more D-Bus round trips
	// for irrelevant configuration. This matters on low-power edge machines.
	if s.Engine == "" {
		if s.State == "unknown" {
			_ = systemdProperty(ctx, obj, "Unit", "ActiveState", &s.State)
			_ = systemdProperty(ctx, obj, "Unit", "SubState", &s.SubState)
			_ = systemdProperty(ctx, obj, "Unit", "LoadState", &s.LoadState)
		}
		s.ObservationState = "single_snapshot"
		return s, errors.Join(errPID, errExec)
	}
	// Unit.GetAll contains potentially large dependency/condition lists. Read
	// it only for server units, where fragment and drop-in identity is needed.
	var props map[string]dbus.Variant
	if err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, systemdDestination+".Unit").Store(&props); err != nil {
		return s, err
	}
	str := func(k string) string { v, _ := props[k].Value().(string); return v }
	s.State, s.SubState, s.LoadState = str("ActiveState"), str("SubState"), str("LoadState")
	if mode := str("UnitFileState"); mode != "" {
		s.StartMode = mode
	}
	s.Source = Source{File: str("FragmentPath"), Line: 1}
	s.NeedDaemonReload, _ = props["NeedDaemonReload"].Value().(bool)
	if v, ok := props["DropInPaths"]; ok {
		_ = dbus.Store([]interface{}{v.Value()}, &s.DropInPaths)
	}
	// GetAll(Service) would collect Environment and other sensitive settings.
	// Only the individually whitelisted properties are requested.
	_ = systemdProperty(ctx, obj, "Service", "WorkingDirectory", &s.WorkingDirectory)
	_ = systemdProperty(ctx, obj, "Service", "RootDirectory", &s.RootDirectory)
	_ = systemdProperty(ctx, obj, "Service", "RootImage", &s.RootImage)
	_ = systemdProperty(ctx, obj, "Service", "Result", &s.Result)
	_ = systemdProperty(ctx, obj, "Service", "ReloadResult", &s.ReloadResult)
	s.ConfigPath, s.ConfigPrefix = serviceConfig(s)
	if s.ConfigPath != "" {
		s.ConfigurationState = "loaded_unit"
	} else if s.ConfigurationState == "" {
		s.ConfigurationState = "unresolved"
	}
	var lastPID uint32
	var lastCommands []systemdExec
	var lastState, lastSub string
	if err := systemdProperty(ctx, obj, "Service", "MainPID", &lastPID); err != nil {
		return s, err
	}
	_ = systemdProperty(ctx, obj, "Unit", "ActiveState", &lastState)
	_ = systemdProperty(ctx, obj, "Unit", "SubState", &lastSub)
	errLastExec := systemdProperty(ctx, obj, "Service", "ExecStart", &lastCommands)
	commandsChanged := len(commands) != len(lastCommands)
	if !commandsChanged {
		for i := range commands {
			commandsChanged = commandsChanged || commands[i].Path != lastCommands[i].Path || !reflect.DeepEqual(commands[i].Args, lastCommands[i].Args)
		}
	}
	s.ObservationState = "stable"
	if pid != lastPID || s.State != lastState || s.SubState != lastSub || commandsChanged {
		s.ObservationState = "changed_during_collection"
		s.PID = 0
	}
	return s, errors.Join(errPID, errExec, errLastExec)
}
