package discovery

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestContainerAPIReadOnlyAndBounded(t *testing.T) {
	fixture, err := os.ReadFile("../testdata/services/docker-containers.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		code       int
		wantError  bool
	}{
		{"inventory", string(fixture), 200, false},
		{"permission denied", "PRIVATE_CONTAINER_TOKEN", 403, true},
		{"redirect", "", 302, true},
		{"invalid JSON", "PRIVATE_CONTAINER_TOKEN", 200, true},
		{"oversize", strings.Repeat(" ", 4<<20+1), 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/containers/json" || r.URL.RawQuery != "all=1" {
					t.Error("unexpected or mutating container API request")
				}
				if r.Header.Get("Authorization") != "" {
					t.Error("sent authentication")
				}
				w.Header().Set("Location", "http://invalid.example.test/secret")
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			items, err := readContainers(ctx, "test-local", func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(srv.URL, "http://"))
			})
			if (err != nil) != tc.wantError {
				t.Fatalf("err=%v", err)
			}
			if err != nil {
				if strings.Contains(err.Error(), "PRIVATE_CONTAINER_TOKEN") {
					t.Fatal("response secret leaked in error")
				}
				return
			}
			if len(items) != 4 || items[0].EngineHint != "nginx" || items[1].EngineHint != "postgresql" || items[2].State != "exited" || items[3].EngineHint != "" || items[1].Ports[0].HostPort != 0 {
				t.Fatalf("%+v", items)
			}
			encoded, _ := json.Marshal(items)
			if strings.Contains(string(encoded), "PRIVATE_CONTAINER_TOKEN") {
				t.Fatal("container command/labels leaked")
			}
		})
	}
}

func TestContainerDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := readContainers(ctx, "test-local", func(ctx context.Context) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() })
	if err == nil {
		t.Fatal("deadline not enforced")
	}
}
