//go:build !windows

package discovery

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"time"
)

type boundedOutput struct {
	data  []byte
	limit int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		return 0, errors.New("service output limit exceeded")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// Only fixed, read-only service-manager verbs are invoked. Never execute the
// service executable, shell commands from unit files, or a binary found in PATH.
func serviceCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, path, args...)
	c.WaitDelay = time.Second
	c.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=cat")
	b := &boundedOutput{limit: 4 << 20}
	c.Stdout = b
	c.Stderr = &boundedOutput{limit: 16 << 10}
	err := c.Run()
	return b.data, err
}

func collectServices(parent context.Context) ([]Service, string, []Finding) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	fail := func(items []Service, err error) ([]Service, string, []Finding) {
		return items, "partial", []Finding{{Code: "services_partial", Severity: "warning", Message: "Service manager collection incomplete: " + err.Error()}}
	}
	if runtime.GOOS == "darwin" {
		data, err := serviceCommand(ctx, "/bin/launchctl", "list")
		items := parseLaunchctl(string(data))
		if err != nil {
			return fail(items, err)
		}
		return items, "complete", nil
	}
	if runtime.GOOS != "linux" {
		return nil, "unsupported", []Finding{{Code: "services_unsupported", Severity: "info", Message: "Service manager collection is not supported on this OS."}}
	}
	return collectSystemd(ctx)
}
