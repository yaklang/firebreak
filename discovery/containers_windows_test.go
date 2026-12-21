//go:build windows

package discovery

import (
	"context"
	"fmt"
	"github.com/Microsoft/go-winio"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestActualLocalNamedPipeContainerTransport(t *testing.T) {
	endpoint := fmt.Sprintf(`\\.\pipe\firebreak-discovery-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	listener, err := winio.ListenPipe(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/containers/json" {
			t.Error("unexpected request")
		}
		_, _ = w.Write([]byte(`[{"Id":"test","Names":["/gateway"],"Image":"caddy:2","State":"running","Ports":[]}]`))
	})}
	defer srv.Close()
	go srv.Serve(listener)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	items, err := readContainers(ctx, endpoint, func(ctx context.Context) (net.Conn, error) { return dialContainerEndpoint(ctx, endpoint) })
	if err != nil || len(items) != 1 || items[0].EngineHint != "caddy" {
		t.Fatalf("items=%+v err=%v", items, err)
	}
}

func TestNativeReadOnlyServiceInventory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	services, state, findings := collectServices(ctx)
	if state == "unavailable" || len(services) == 0 {
		t.Fatalf("state=%s services=%d findings=%+v", state, len(services), findings)
	}
	found := false
	for _, s := range services {
		if s.Manager != "windows-scm" || s.Name == "" {
			t.Fatal("invalid native service record")
		}
		if s.State == "running" {
			found = true
		}
	}
	if !found {
		t.Fatal("native collector found no running Windows services")
	}
}
