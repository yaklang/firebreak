package edge

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalProxyClientIdentity(t *testing.T) {
	for _, tc := range []struct {
		peer   string
		ip     string
		want   int
		client string
	}{
		{"127.0.0.1:8181", "203.0.113.7", 200, "203.0.113.7:8181"},
		{"[::1]:1010", "2001:db8::5", 200, "[2001:db8::5]:1010"},
		{"192.0.2.5:8181", "203.0.113.7", 403, ""},
		{"127.0.0.1:8181", "", 400, ""},
		{"127.0.0.1:8181", "192.0.2.8, 198.51.100.7", 400, ""},
		{"127.0.0.1:8181", "192.0.2.8\n198.51.100.7", 400, ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		for _, part := range strings.Split(tc.ip, "\n") {
			r.Header.Add("X-Real-IP", part)
		}
		r.Header.Set("X-Forwarded-For", "198.51.100.22")
		w := httptest.NewRecorder()
		localProxy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RemoteAddr != tc.client || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
				t.Errorf("unexpected peer %s or forwarding headers", r.RemoteAddr)
			}
		})).ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%+v: got %d", tc, w.Code)
		}
	}
}
func TestLocalProxyRequiresLoopbackListener(t *testing.T) {
	if err := Run(context.Background(), []string{"--local-proxy", "--listen", "0.0.0.0:0"}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "--local-proxy") {
		t.Fatalf("got %v", err)
	}
}
