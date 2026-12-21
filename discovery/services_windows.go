//go:build windows

package discovery

import (
	"context"
	"fmt"
	"sort"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func collectServices(ctx context.Context) ([]Service, string, []Finding) {
	// The mgr convenience methods request ALL_ACCESS. Use minimum read rights
	// so ordinary accounts can inspect services without control permissions.
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, "unavailable", []Finding{{Code: "services_unavailable", Severity: "warning", Message: "Cannot enumerate Windows services: " + err.Error()}}
	}
	m := mgr.Mgr{Handle: h}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil, "unavailable", []Finding{{Code: "services_unavailable", Severity: "warning", Message: err.Error()}}
	}
	var services []Service
	missed := 0
	sort.Strings(names)
	if len(names) > 2048 {
		missed = len(names) - 2048
		names = names[:2048]
	}
	for _, name := range names {
		if ctx.Err() != nil {
			missed++
			break
		}
		ptr, e := windows.UTF16PtrFromString(name)
		if e != nil {
			missed++
			continue
		}
		handle, e := windows.OpenService(m.Handle, ptr, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
		if e != nil {
			missed++
			services = append(services, Service{Name: name, Manager: "windows-scm", State: "unknown"})
			continue
		}
		s := mgr.Service{Name: name, Handle: handle}
		cfg, ce := s.Config()
		status, se := s.Query()
		s.Close()
		item := Service{Name: name, Manager: "windows-scm", State: "unknown"}
		if ce == nil {
			item.Args, _ = windows.DecomposeCommandLine(cfg.BinaryPathName)
			if len(item.Args) > 0 {
				item.Executable = item.Args[0]
			}
			item.StartMode = strconv.Itoa(int(cfg.StartType))
		} else {
			missed++
		}
		if se == nil {
			item.PID = int32(status.ProcessId)
			switch status.State {
			case svc.Running:
				item.State = "running"
			case svc.Stopped:
				item.State = "stopped"
			case svc.Paused:
				item.State = "paused"
			default:
				item.State = "transitioning"
			}
		} else {
			missed++
		}
		item.Engine = serverEngine(Process{Name: item.Executable, Executable: item.Executable, Args: item.Args})
		// IIS uses shared svchost/http.sys services; don't label other svchosts.
		if name == "W3SVC" || name == "WAS" {
			item.Engine = "iis"
		}
		services = append(services, item)
	}
	if missed > 0 {
		return services, "partial", []Finding{{Code: "services_partial", Severity: "warning", Message: fmt.Sprintf("%d Windows service queries were inaccessible or interrupted.", missed)}}
	}
	return services, "complete", nil
}
