package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

func TestAtomicSingleSiteAndRecovery(t *testing.T) {
	dir := t.TempDir()
	a, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(dir); err == nil {
		other.Close()
		t.Fatal("second instance obtained same data directory")
	}
	var wg sync.WaitGroup
	for _, host := range []string{"one.test", "two.test"} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if err := a.Apply(contracts.Policy{Site: h, Mode: "honeypot"}); err != nil && !errors.Is(err, ErrConflict) {
				t.Error(err)
			}
		}(host)
	}
	wg.Wait()
	saved := a.Current()
	if saved.Revision != 1 {
		t.Fatal(saved)
	}
	if err := a.Apply(contracts.Policy{Revision: 1, Site: "three.test", Mode: "waf"}); err == nil || saved != a.Current() {
		t.Fatal("failed update changed site")
	}
	r := httptest.NewRequest("GET", "/api/status?password=neverstore", nil)
	r.Host = saved.Site
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "revision") {
		t.Fatal("management route exposed")
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Current() != saved {
		t.Fatal("lost config")
	}
	events, err := b.store.recent()
	if err != nil || len(events) != 2 || events[0].Kind != "honeypot" {
		t.Fatal(events, err)
	}
	raw, _ := json.Marshal(events)
	if bytes.Contains(raw, []byte("neverstore")) || bytes.Contains(raw, []byte(r.RemoteAddr)) {
		t.Fatal("saved identifying data")
	}
}
func TestManagementBoundary(t *testing.T) {
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	tok := strings.Repeat("x", 64)
	admin := a.Admin(tok, nil)
	invoke := func(method, path, body, auth, host, peer, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+auth)
		req.Host = host
		req.RemoteAddr = peer
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, req)
		return w
	}
	here := "127.0.0.1:9876"
	for _, tc := range []struct {
		auth, host, peer, origin string
		want                     int
	}{
		{tok, here, here, "", 200}, {"", here, here, "", 401}, {tok, "evil.invalid", here, "", 403}, {tok, here, "192.0.2.2:1234", "", 403}, {tok, here, here, "https://evil.invalid", 403},
	} {
		w := invoke("GET", "/api/status", "", tc.auth, tc.host, tc.peer, tc.origin)
		if w.Code != tc.want {
			t.Fatal(w.Code, tc.want)
		}
	}
	bad := `{"site":"a.test","mode":"honeypot","sites":["b.test"]}`
	if invoke("PUT", "/api/policy", bad, tok, here, here, "").Code != 400 {
		t.Fatal("unknown fields")
	}
	review := `{"coverage":"no_match","label":"false_negative"}`
	res := invoke("POST", "/api/reviews", review, tok, here, here, "")
	if res.Code != 201 || strings.Contains(res.Body.String(), "training\":true") {
		t.Fatal(res.Code, res.Body.String())
	}
	if invoke("POST", "/api/reviews", `{"label":"false_positive"}`, tok, here, here, "").Code != 400 {
		t.Fatal("missing evidence accepted")
	}
	for _, addr := range []string{"0.0.0.0:8081", "[::]:9080", "192.0.2.2:80", "127.0.0.1:1234@remote.invalid"} {
		if Run(context.Background(), []string{"--admin", addr, "--data", t.TempDir()}, nil, io.Discard) == nil {
			t.Fatal("remote listener allowed")
		}
	}
}

func TestPatrolSendsOnlyCounters(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "private.invalid") || !strings.Contains(string(raw), "requests") {
			t.Error("wrong model input")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"只读摘要"}}],"usage":{"total_tokens":17}}`)
	}))
	defer server.Close()
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err = a.Apply(contracts.Policy{Site: "private.invalid", Mode: "honeypot"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = a.StartPatrol(ctx, server.URL, "local", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for a.Status().Patrol.Runs == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a.Status().Patrol.Tokens != 17 || a.Current().Revision != 1 {
		t.Fatal(a.Status())
	}
}

func TestStandaloneWAFDefaults(t *testing.T) {
	for _, tc := range []struct {
		flag string
		want bool
	}{{"", true}, {"--enforce=false", false}} {
		dir := t.TempDir()
		args := []string{"--data", dir, "--listen", "127.0.0.1:0", "--admin", "127.0.0.1:0", "--site", "demo.test", "--origin", "http://127.0.0.1:8899"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := Run(ctx, args, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		a, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if a.Current().Enforce != tc.want {
			t.Fatal("wrong CLI default", tc.flag)
		}
		a.Close()
	}
	a, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	token := strings.Repeat("x", 64)
	admin := a.Admin(token, nil)
	for i, setup := range []struct {
		option string
		want   bool
	}{{"", true}, {`,"enforce":false`, false}, {"", false}} {
		body := `{"site":"demo.test","mode":"waf","origin":"http://127.0.0.1:8899","revision":` + strconv.Itoa(i) + setup.option + "}"
		req := httptest.NewRequest("PUT", "/api/policy", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Host, req.RemoteAddr = "127.0.0.1:9080", "127.0.0.1:10000"
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, req)
		if w.Code != 200 || a.Current().Enforce != setup.want {
			t.Fatalf("policy %d status %d, enforce %t", i, w.Code, a.Current().Enforce)
		}
	}
}
