//go:build !windows

package discovery

import (
	"context"
	"net"
	"os"
	"path/filepath"
)

func containerEndpoints() []string {
	roots := []string{"/var/run/docker.sock", "/run/podman/podman.sock"}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" && filepath.IsAbs(dir) {
		roots = append(roots, filepath.Join(dir, "docker.sock"), filepath.Join(dir, "podman", "podman.sock"))
	}
	if dir, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(dir, ".docker", "run", "docker.sock"))
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range roots {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			if !os.IsNotExist(err) {
				out = append(out, p)
			}
			continue
		}
		if !seen[real] {
			out = append(out, real)
			seen[real] = true
		}
	}
	return out
}
func dialContainerEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", endpoint)
}
