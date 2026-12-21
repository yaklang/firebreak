package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	ID     string `json:"id"`
	Engine string `json:"engine"`
	Entry  string `json:"entry"`
	Expect struct {
		SiteCount        int      `json:"siteCount"`
		State            string   `json:"state"`
		Names            []string `json:"names"`
		Ports            []int    `json:"ports"`
		Roots            []string `json:"roots"`
		Targets          []string `json:"targets"`
		Endpoints        []string `json:"endpoints"`
		Addresses        []string `json:"addresses"`
		Certificates     []string `json:"certificates"`
		Codes            []string `json:"codes"`
		Kinds            []string `json:"kinds"`
		Absent           []string `json:"absent"`
		SourceLines      []int    `json:"sourceLines"`
		TLSBindings      *int     `json:"tlsBindings"`
		BindingCount     *int     `json:"bindingCount"`
		RouteCount       *int     `json:"routeCount"`
		ConfigFiles      *int     `json:"configFiles"`
		ConditionalSites *int     `json:"conditionalSites"`
	} `json:"expect"`
}

func fixtures(t testing.TB) []fixture {
	t.Helper()
	data, err := os.ReadFile("../testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []fixture
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	extra, err := os.ReadFile("../testdata/extended-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var extended []fixture
	if err := json.Unmarshal(extra, &extended); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, extended...)
	return cases
}

func TestConfigurationCorpus(t *testing.T) {
	for _, tc := range fixtures(t) {
		t.Run(tc.ID, func(t *testing.T) {
			opts := Options{Root: filepath.Join("..", "testdata", "configs", tc.ID), Configs: []ConfigInput{{Engine: tc.Engine, Path: tc.Entry}}}
			r, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if r.State != tc.Expect.State || len(r.Sites) != tc.Expect.SiteCount {
				t.Fatalf("state=%s sites=%d, want %s / %d; findings=%+v", r.State, len(r.Sites), tc.Expect.State, tc.Expect.SiteCount, r.Findings)
			}
			if r.RuntimeCollected || len(r.Listeners) != 0 {
				t.Fatal("offline discovery touched runtime")
			}
			var names, roots, targets, endpoints, addresses, certificates, kinds, codes []string
			var ports, lines []int
			tlsCount, bindings, routes, files, conditional := 0, 0, 0, 0, 0
			ids := map[string]bool{}
			for _, s := range r.Sites {
				if ids[s.ID] {
					t.Fatal("sites merged or IDs collide")
				}
				ids[s.ID] = true
				names = append(names, s.Names...)
				roots = append(roots, s.DocumentRoot)
				lines = append(lines, s.Source.Line)
				certificates = append(certificates, s.CertificateFiles...)
				if len(s.Conditions) > 0 {
					conditional++
				}
				for _, b := range s.Bindings {
					bindings++
					ports = append(ports, b.Port)
					addresses = append(addresses, b.Address)
					if b.TLS {
						tlsCount++
					}
				}
				for _, route := range s.Routes {
					routes++
					targets = append(targets, route.Target)
					endpoints = append(endpoints, route.Endpoints...)
					kinds = append(kinds, route.Kind)
				}
			}
			for _, s := range r.Servers {
				files += len(s.ConfigFiles)
				for _, f := range s.ConfigFiles {
					if len(f.SHA256) != 64 {
						t.Fatal("config fingerprint missing")
					}
				}
			}
			for _, f := range r.Findings {
				codes = append(codes, f.Code)
			}
			for _, pair := range []struct {
				actual, expected []string
				field            string
			}{
				{names, tc.Expect.Names, "names"}, {roots, tc.Expect.Roots, "roots"}, {targets, tc.Expect.Targets, "targets"},
				{endpoints, tc.Expect.Endpoints, "endpoints"}, {addresses, tc.Expect.Addresses, "addresses"}, {certificates, tc.Expect.Certificates, "certificates"},
				{kinds, tc.Expect.Kinds, "route kinds"}, {codes, tc.Expect.Codes, "findings"},
			} {
				for _, expected := range pair.expected {
					if !slices.Contains(pair.actual, expected) {
						t.Errorf("%s missing %q; actual=%v", pair.field, expected, pair.actual)
					}
				}
			}
			for _, expected := range tc.Expect.Ports {
				if !slices.Contains(ports, expected) {
					t.Errorf("port %d missing: %v", expected, ports)
				}
			}
			for _, expected := range tc.Expect.SourceLines {
				if !slices.Contains(lines, expected) {
					t.Errorf("source line %d missing: %v", expected, lines)
				}
			}
			for _, count := range []struct {
				actual   int
				expected *int
				field    string
			}{
				{tlsCount, tc.Expect.TLSBindings, "TLS bindings"}, {bindings, tc.Expect.BindingCount, "bindings"},
				{routes, tc.Expect.RouteCount, "routes"}, {files, tc.Expect.ConfigFiles, "files"}, {conditional, tc.Expect.ConditionalSites, "conditional sites"},
			} {
				if count.expected != nil && count.actual != *count.expected {
					t.Errorf("%s=%d, want %d", count.field, count.actual, *count.expected)
				}
			}
			encoded, _ := json.Marshal(r)
			for _, secret := range tc.Expect.Absent {
				if strings.Contains(string(encoded), secret) {
					t.Errorf("report leaked %q", secret)
				}
			}
			r2, err := Discover(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(r.Sites, r2.Sites) || !reflect.DeepEqual(r.Servers, r2.Servers) {
				t.Fatal("inventory IDs/order are unstable across snapshots")
			}
		})
	}
}

func writeConfig(t testing.TB, root, name, data string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hasCode(r *Report, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestIncludeConfinementAndBudgets(t *testing.T) {
	t.Run("parent traversal", func(t *testing.T) {
		root := t.TempDir()
		writeConfig(t, root, "nginx.conf", "http { include ../../escape.conf; }")
		r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}})
		if err != nil || !hasCode(r, "include_path") {
			t.Fatalf("%+v %v", r, err)
		}
	})
	t.Run("symlink escape", func(t *testing.T) {
		root := t.TempDir()
		outside := writeConfig(t, t.TempDir(), "private.conf", "server { listen 80; }")
		if err := os.Symlink(outside, filepath.Join(root, "escape.conf")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		writeConfig(t, root, "nginx.conf", "http { include escape.conf; }")
		r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}})
		if err != nil || !hasCode(r, "include_path") || len(r.Sites) != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*Options)
	}{
		{"size", func(o *Options) { o.MaxFileBytes = 10 }}, {"total", func(o *Options) { o.MaxTotalBytes = 40 }},
		{"file count", func(o *Options) { o.MaxFiles = 1 }}, {"depth", func(o *Options) { o.MaxDepth = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeConfig(t, root, "nginx.conf", "http { include one.conf; }")
			writeConfig(t, root, "one.conf", "include two.conf;")
			writeConfig(t, root, "two.conf", "server { listen 80; server_name example.test; }")
			opts := Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}}
			tc.mutate(&opts)
			r, err := Discover(context.Background(), opts)
			if err != nil || r.State != "partial" || !hasCode(r, "config_read") {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r, err := Discover(ctx, Options{Root: filepath.Join("..", "testdata", "configs", "nginx-static"), Configs: []ConfigInput{{Engine: "nginx", Path: "/etc/nginx/nginx.conf"}}})
		if err != nil || r.State != "partial" {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

type fixedCollector struct {
	snapshot Snapshot
	err      error
	calls    *int
}

func (f fixedCollector) Collect(context.Context) (Snapshot, error) {
	if f.calls != nil {
		*f.calls++
	}
	return f.snapshot, f.err
}

func TestRuntimeEvidenceRequiresOwningProcess(t *testing.T) {
	root := t.TempDir()
	config := writeConfig(t, root, "nginx.conf", "http { server { listen 127.0.0.1:8080; server_name app.example.test; } }")
	master := Process{PID: 10, ParentPID: 1, Name: "nginx", Args: []string{"nginx", "-c", config}}
	worker := Process{PID: 11, ParentPID: 10, Name: "nginx", Args: []string{"nginx: worker process"}}
	for _, tc := range []struct {
		name     string
		pid      int32
		address  string
		complete bool
		want     string
	}{
		{"worker", 11, "127.0.0.1", true, "listener_observed"}, {"other process", 42, "127.0.0.1", true, "not_observed"},
		{"unresolved owner", 0, "127.0.0.1", true, "not_observed"}, {"different IP", 10, "192.0.2.1", true, "not_observed"},
		{"partial runtime", 42, "127.0.0.1", false, "not_checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := Snapshot{Complete: tc.complete, Processes: []Process{master, worker}, Listeners: []Listener{{Address: tc.address, Port: 8080, PID: tc.pid}}}
			r, err := Discover(context.Background(), Options{Configs: []ConfigInput{{Engine: "nginx", Path: config}}, Collector: fixedCollector{snapshot: snapshot}})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Sites) != 1 || r.Sites[0].Runtime != tc.want {
				t.Fatalf("sites=%+v", r.Sites)
			}
			var owner Server
			for _, s := range r.Servers {
				if s.ID == r.Sites[0].ServerID {
					owner = s
				}
			}
			if len(owner.Processes) != 2 {
				t.Fatal("master/worker correlation lost")
			}
		})
	}
}

func TestRootDoesNotCollectHostOrProbe(t *testing.T) {
	calls := 0
	opts := Options{Root: filepath.Join("..", "testdata", "configs", "nginx-static"), Collector: fixedCollector{calls: &calls}}
	r, err := Discover(context.Background(), opts)
	if err != nil || calls != 0 || len(r.Sites) != 1 || r.Host.Name != "offline-snapshot" {
		t.Fatalf("%+v %v calls=%d", r, err, calls)
	}
	opts.ProbeHTTP = true
	if _, err := Discover(context.Background(), opts); err == nil {
		t.Fatal("offline probe must be rejected")
	}
}

func TestPermissionFailureIsPartial(t *testing.T) {
	r, err := Discover(context.Background(), Options{Collector: fixedCollector{err: errors.New("permission denied")}, Configs: []ConfigInput{{Engine: "nginx", Path: filepath.Join(t.TempDir(), "missing.conf")}}})
	if err != nil || r.State != "partial" || !hasCode(r, "runtime_partial") || r.RuntimeCollected {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestWebsiteCoverageSurvivesSupplementalScanLimit(t *testing.T) {
	dir := t.TempDir()
	config := writeConfig(t, dir, "nginx.conf", `http { server { listen 80; listen [::]:443 ssl; server_name example.test; location / { if ($request_method = HEAD) { return 200; } } } }`)
	collector := fixedCollector{snapshot: Snapshot{Complete: true, Processes: []Process{{PID: 42, Name: "nginx", Args: []string{"nginx", "-c", config}}}, Listeners: []Listener{
		{Address: "0.0.0.0", Port: 80, PID: 42}, {Address: "::", Port: 443, PID: 42},
	}}}
	options := Options{Configs: []ConfigInput{{Engine: "nginx", Path: config}}, Collector: collector, ScanDirs: []string{dir}, ScanMaxEntries: 1}
	report, err := Discover(context.Background(), options)
	if err != nil || report.State != "partial" || report.WebsiteState != "complete" || !hasCode(report, "conditional_route") || !hasCode(report, "scan_limited") {
		t.Fatalf("expected complete website entrances with supplemental warnings: %+v %v", report, err)
	}
	if len(report.Sites) != 1 || len(report.Sites[0].Bindings) != 2 || len(report.Sites[0].ObservedPIDs) != 1 {
		t.Fatal("HTTP/HTTPS binding evidence was lost")
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	report, err = Discover(context.Background(), options)
	if err != nil || report.WebsiteState != "partial" || !hasCode(report, "config_read") {
		t.Fatalf("an unreadable web configuration must still be partial: %+v %v", report, err)
	}
}

func listenerOf(t *testing.T, raw string) Listener {
	t.Helper()
	u, _ := url.Parse(raw)
	ip, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return Listener{Address: ip, Port: p, PID: int32(os.Getpid())}
}

func TestLocalProbeHTTPAndTLS(t *testing.T) {
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" {
			t.Errorf("method=%s", r.Method)
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("probe forwarded credentials")
		}
		w.Header().Set("Server", "fixture-server")
		w.WriteHeader(405)
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	for _, tc := range []struct {
		name, endpoint, scheme string
		tls                    bool
	}{{"http", plain.URL, "http", false}, {"https", secure.URL, "https", true}} {
		t.Run(tc.name, func(t *testing.T) {
			u, _ := url.Parse(tc.endpoint)
			p := probeHTTP(context.Background(), u.Host, "virtual.example.test", tc.tls, time.Second)
			if p.State != "http" || p.Scheme != tc.scheme || p.StatusCode != 405 || p.Server != "fixture-server" || p.TLSVerified {
				t.Fatalf("%+v", p)
			}
		})
	}
	if calls.Load() != 2 {
		t.Fatalf("unexpected request count %d", calls.Load())
	}
}

func TestProbeDoesNotFollowRedirectOrDNS(t *testing.T) {
	var followed atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "unresolvable.invalid" {
			t.Errorf("Host=%q", r.Host)
		}
		http.Redirect(w, r, destination.URL, 302)
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	p := probeHTTP(context.Background(), u.Host, "unresolvable.invalid", false, time.Second)
	if p.StatusCode != 302 || followed.Load() != 0 {
		t.Fatalf("probe=%+v followed=%d", p, followed.Load())
	}
}

func TestDirectServiceAndUpstreamDeduplication(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	l := listenerOf(t, server.URL)
	r := &Report{Listeners: []Listener{l}, Sites: []Site{}}
	probeListeners(context.Background(), r, defaults(Options{}))
	if len(r.Sites) != 1 || r.Sites[0].Kind != "service" {
		t.Fatalf("%+v", r)
	}
	r = &Report{Listeners: []Listener{l}, Sites: []Site{{Routes: []Route{{Target: "http://pool", Endpoints: []string{strings.TrimPrefix(server.URL, "http://")}}}}}}
	probeListeners(context.Background(), r, defaults(Options{}))
	if len(r.Sites) != 1 {
		t.Fatal("gateway origin must not be duplicated as a separate website")
	}
}

func TestProbeDeadlineAndLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	start := time.Now()
	u, _ := url.Parse(server.URL)
	p := probeHTTP(context.Background(), u.Host, "", false, 40*time.Millisecond)
	if p.State != "not_confirmed" || time.Since(start) > time.Second {
		t.Fatalf("probe escaped timeout: %+v", p)
	}
	r := &Report{Listeners: []Listener{listenerOf(t, server.URL), {Address: "203.0.113.1", Port: 1234}}}
	probeListeners(context.Background(), r, defaults(Options{MaxProbes: 1, ProbeTimeout: 10 * time.Millisecond}))
	if !hasCode(r, "probe_limit") {
		t.Fatal("probe truncation must be visible")
	}
}

func TestProcessArgumentVariants(t *testing.T) {
	for _, tc := range []struct {
		p            Process
		path, prefix string
	}{
		{Process{Name: "nginx", Args: []string{"nginx: master process /usr/sbin/nginx -p /opt/web -c conf/nginx.conf"}}, filepath.FromSlash("/opt/web/conf/nginx.conf"), "/opt/web"},
		{Process{Name: "nginx", Args: []string{"nginx", "-c/etc/nginx/nginx.conf"}}, "/etc/nginx/nginx.conf", ""},
		{Process{Name: "httpd", Args: []string{"httpd", "-d", "/opt/httpd", "-f", "conf/httpd.conf"}}, filepath.FromSlash("/opt/httpd/conf/httpd.conf"), "/opt/httpd"},
	} {
		// Unix absolute paths are interpreted by the Unix host collector; on
		// Windows use equivalent absolute volume paths for this OS-level test.
		if runtime.GOOS == "windows" {
			continue
		}
		name, prefix := processConfig(tc.p)
		if name != tc.path || prefix != tc.prefix {
			t.Errorf("got %q / %q", name, prefix)
		}
	}
	if serverEngine(Process{Name: "fake-nginx-worker"}) != "" || serverEngine(Process{Name: "httpd.exe"}) != "apache" {
		t.Fatal("process name matching too broad")
	}
}

func TestHostCollectorObservesRealListener(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	expected := listenerOf(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	snapshot, err := (HostCollector{}).Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range snapshot.Listeners {
		if l.Port == expected.Port && l.Address == expected.Address {
			if l.PID != expected.PID {
				t.Fatalf("listener belongs to PID %d, expected %d", l.PID, expected.PID)
			}
			for _, p := range snapshot.Processes {
				if p.PID == expected.PID {
					return
				}
			}
			t.Fatal("listener owner missing from process inventory")
		}
	}
	t.Fatalf("real TCP listener %s:%d not found", expected.Address, expected.Port)
}

func TestSensitiveRoutingTargets(t *testing.T) {
	for raw, expected := range map[string]string{
		"http://user:secret@${host}:8080/a?token=secret":                 "http://${host}:8080/a",
		"unix:/run/php.sock|fcgi://user:secret@localhost/a?token=secret": "unix:/run/php.sock|fcgi://localhost/a",
		"https://user:secret@[::1]:8443/a#secret":                        "https://[::1]:8443/a",
	} {
		if got := safeTarget(raw); got != expected {
			t.Errorf("got %q want %q", got, expected)
		}
	}
}

func TestRemoteUpstreamDoesNotHideLocalService(t *testing.T) {
	sites := []Site{{Routes: []Route{{Target: "http://203.0.113.1:9000"}}}}
	listener := Listener{Address: "0.0.0.0", Port: 9000, PID: 42}
	if representedListener(sites, listener, map[string]bool{}) {
		t.Fatal("remote upstream hid an unrelated local wildcard listener")
	}
	sites = []Site{{Bindings: []Binding{{Address: "0.0.0.0", Port: 9000}}, Runtime: "not_observed"}}
	if representedListener(sites, listener, map[string]bool{}) {
		t.Fatal("inactive gateway hid a different HTTP service")
	}
}

func TestNativeStartupPathsAndPrivateArguments(t *testing.T) {
	root := t.TempDir()
	p := Process{Name: "nginx", Args: []string{"nginx", "-p", root, "-cconf/nginx.conf", "-g", "env SECRET_CREDENTIAL;"}}
	name, prefix := processConfig(p)
	if name != filepath.Join(root, "conf", "nginx.conf") || prefix != root {
		t.Fatalf("%s / %s", name, prefix)
	}
	data, _ := json.Marshal(p)
	if strings.Contains(string(data), "SECRET_CREDENTIAL") {
		t.Fatal("startup arguments serialized")
	}
	processTitle := "nginx: master process nginx -p \"" + filepath.ToSlash(root) + "\" -c conf/nginx.conf"
	p.Args = []string{processTitle}
	name, _ = processConfig(p)
	if filepath.Clean(name) != filepath.Join(root, "conf", "nginx.conf") {
		t.Fatalf("master process title path: %s", name)
	}
}

func TestDuplicateIncludesHaveUniqueSiteIDs(t *testing.T) {
	root := t.TempDir()
	writeConfig(t, root, "nginx.conf", "http { include site.conf; include site.conf; }")
	writeConfig(t, root, "site.conf", "server { listen 80; server_name duplicate.example.test; }")
	r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}})
	if err != nil || len(r.Sites) != 1 || !hasCode(r, "duplicate_site_source") {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestDemoAndBindingSemantics(t *testing.T) {
	t.Run("demo", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: "../testdata/demo"})
		if err != nil || r.State != "complete" || len(r.Servers) != 2 || len(r.Sites) != 3 {
			t.Fatalf("%+v %v", r, err)
		}
	})
	t.Run("quic is not tcp", func(t *testing.T) {
		root := t.TempDir()
		path := writeConfig(t, root, "nginx.conf", "http { server { listen 443 quic; server_name quic.example.test; } }")
		p := Process{PID: 1234, Name: "nginx", Args: []string{"nginx", "-c", path}}
		r, err := Discover(context.Background(), Options{Configs: []ConfigInput{{Engine: "nginx", Path: path}}, Collector: fixedCollector{snapshot: Snapshot{Complete: true, Processes: []Process{p}, Listeners: []Listener{{Address: "0.0.0.0", Port: 443, PID: 1234}}}}})
		if err != nil {
			t.Fatal(err)
		}
		if r.Sites[0].Bindings[0].Transport != "udp" || r.Sites[0].Runtime == "listener_observed" {
			t.Fatalf("%+v", r.Sites[0])
		}
	})
	t.Run("Apache public scheme is not TLS termination", func(t *testing.T) {
		root := t.TempDir()
		writeConfig(t, root, "httpd.conf", "<VirtualHost *:8080>\nServerName https://public.example.test:443\n</VirtualHost>")
		r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "apache", Path: "/httpd.conf"}}})
		if err != nil {
			t.Fatal(err)
		}
		if r.Sites[0].Names[0] != "public.example.test" || r.Sites[0].Bindings[0].TLS {
			t.Fatalf("%+v", r.Sites[0])
		}
	})
	t.Run("relative startup prefix stays unknown", func(t *testing.T) {
		p := Process{Name: "nginx", Args: []string{"nginx", "-c", "conf/nginx.conf"}, WorkingDirectory: t.TempDir()}
		if path, _ := processConfig(p); path != "" {
			t.Fatal("current cwd must not become startup prefix")
		}
		p.PID = 1234
		r, err := Discover(context.Background(), Options{Configs: []ConfigInput{{Engine: "apache", Path: filepath.Join(t.TempDir(), "missing.conf")}}, Collector: fixedCollector{snapshot: Snapshot{Complete: true, Processes: []Process{p}}}})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range r.Servers {
			if s.Engine == "nginx" && s.State == "config_unavailable" && len(s.Processes) == 1 {
				found = true
			}
		}
		if !found {
			t.Fatal("observed process disappeared when config path was unresolved")
		}
	})
}

func TestUTF8ConfigArgumentsRemainIntact(t *testing.T) {
	root := t.TempDir()
	writeConfig(t, root, "nginx.conf", "http { server { listen 80; server_name 中文.example.test; root /srv/情侣/网站; } }")
	r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 1 || r.Sites[0].DocumentRoot != "/srv/情侣/网站" || r.Sites[0].Names[0] != "中文.example.test" {
		t.Fatalf("%+v", r.Sites)
	}
}

func TestThousandIndependentSites(t *testing.T) {
	root := t.TempDir()
	var conf strings.Builder
	conf.WriteString("http {\n")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&conf, "server { listen 80; server_name site-%d.example.test; root /srv/site-%d; }\n", i, i)
	}
	conf.WriteString("}")
	writeConfig(t, root, "nginx.conf", conf.String())
	r, err := Discover(context.Background(), Options{Root: root, Configs: []ConfigInput{{Engine: "nginx", Path: "/nginx.conf"}}})
	if err != nil || len(r.Sites) != 1000 || r.State != "complete" {
		t.Fatalf("sites=%d %v", len(r.Sites), err)
	}
	ids := map[string]bool{}
	for _, s := range r.Sites {
		ids[s.ID] = true
	}
	if len(ids) != 1000 {
		t.Fatal("site IDs collide")
	}
}

func FuzzNginxParser(f *testing.F) {
	for _, input := range []string{"http { server { listen 80; } }", "http { include ${ROOT}/x; }", "# comment\n", "root \"semi;brace{}\";"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			t.Skip()
		}
		_, _ = parseNginx(input, "fuzz.conf", 16)
	})
}

func FuzzApacheParser(f *testing.F) {
	for _, input := range []string{"<VirtualHost *:80>\nServerName a\n</VirtualHost>", "IncludeOptional x\n", "Define X \"a b\"\n"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			t.Skip()
		}
		_, _ = parseApache(input, "fuzz.conf", 16)
	})
}
