//go:build windows

package discovery

import (
	"context"
	"github.com/Microsoft/go-winio"
	"net"
)

func containerEndpoints() []string { return []string{`\\.\pipe\docker_engine`} }
func dialContainerEndpoint(ctx context.Context, endpoint string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, endpoint)
}
