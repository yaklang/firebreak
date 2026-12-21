package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestProcessSignatureCorpus(t *testing.T) {
	data, err := os.ReadFile("../testdata/runtime/processes.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Executable, Engine string
		Args                     []string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 70 {
		t.Fatal("runtime coverage unexpectedly shrank")
	}
	for _, tc := range cases {
		t.Run(tc.Name+"/"+tc.Engine, func(t *testing.T) {
			p := Process{Name: tc.Name, Executable: tc.Executable, Args: tc.Args}
			if got := serverEngine(p); got != tc.Engine {
				t.Fatalf("got %q, want %q", got, tc.Engine)
			}
		})
	}
}

func TestBoundedDirectoryDiscovery(t *testing.T) {
	root := filepath.Join("..", "testdata", "scan-root")
	r, err := Discover(context.Background(), Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 2 || len(r.Servers) != 2 || r.Scan.State != "complete" || len(r.Services) != 1 || r.Services[0].State != "configured" {
		t.Fatalf("servers=%d sites=%d scan=%+v services=%+v findings=%+v", len(r.Servers), len(r.Sites), r.Scan, r.Services, r.Findings)
	}
	var kinds []string
	for _, a := range r.Artifacts {
		kinds = append(kinds, a.Kind)
	}
	for _, kind := range []string{"compose", "node-project", "python-project", "java-project", "dotnet-project", "systemd-unit", "systemd-socket", "launchd-plist"} {
		if !slices.Contains(kinds, kind) {
			t.Errorf("missing %s", kind)
		}
	}
	encoded, _ := json.Marshal(r)
	for _, secret := range []string{"PRIVATE_UNIT_TOKEN", "PRIVATE_COMPOSE_TOKEN", "SHOULD_NOT_BE_DISCOVERED"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("leaked %s", secret)
		}
	}
	for _, s := range r.Sites {
		if s.Runtime != "not_checked" {
			t.Fatal("file candidates promoted to running")
		}
	}
	t.Run("entry budget", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, ScanMaxEntries: 3})
		if err != nil {
			t.Fatal(err)
		}
		if r.Scan.Entries > 3 || !r.Scan.Truncated || !hasCode(r, "scan_limited") || r.State != "partial" {
			t.Fatalf("%+v", r.Scan)
		}
	})
	t.Run("candidate budget", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, ScanMaxConfigs: 1})
		if err != nil {
			t.Fatal(err)
		}
		if r.Scan.Candidates > 1 || !r.Scan.Truncated || r.State != "partial" {
			t.Fatalf("%+v", r.Scan)
		}
	})
	t.Run("depth budget", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, ScanDepth: 1})
		if err != nil {
			t.Fatal(err)
		}
		if r.Scan.DepthLimited == 0 || r.State != "partial" {
			t.Fatalf("%+v", r.Scan)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, NoScan: true})
		if err != nil {
			t.Fatal(err)
		}
		if r.Scan.State != "disabled" || len(r.Sites) > 0 {
			t.Fatalf("%+v", r.Scan)
		}
	})
	t.Run("explicit root", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, ScanDirs: []string{"/opt/custom/frontend"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Sites) != 1 || len(r.Scan.Roots) != 1 {
			t.Fatalf("sites=%d scan=%+v", len(r.Sites), r.Scan)
		}
	})
	t.Run("missing root", func(t *testing.T) {
		r, err := Discover(context.Background(), Options{Root: root, ScanDirs: []string{"/does-not-exist"}})
		if err != nil {
			t.Fatal(err)
		}
		if !hasCode(r, "scan_root") || r.State != "partial" {
			t.Fatal("missing root hidden")
		}
	})
}

func TestScannerSkipsDependencyAndSymlinkDirectories(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{".git", "node_modules", "vendor", "logs", ".ssh", ".aws", "testdata", "fixtures", ".data"} {
		writeConfig(t, root, dir+"/nginx.conf", "http { server { listen 1; } }")
	}
	writeConfig(t, root, "visible/Caddyfile", ":8080 {\n root * /srv/site\n}\n")
	r, err := Discover(context.Background(), Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 1 || r.Scan.SkippedDirectories != 9 {
		t.Fatalf("sites=%d scan=%+v", len(r.Sites), r.Scan)
	}
	out := t.TempDir()
	writeConfig(t, out, "nginx.conf", "http { server { listen 2; } }")
	if err := os.Symlink(out, filepath.Join(root, "external")); err != nil {
		t.Logf("symlink creation unavailable on this host: %v", err)
		return
	}
	r, err = Discover(context.Background(), Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 1 || r.Scan.SkippedSymlinks != 1 {
		t.Fatalf("sites=%d scan=%+v", len(r.Sites), r.Scan)
	}
}

func TestUnknownListenersAndServiceStates(t *testing.T) {
	config := writeConfig(t, t.TempDir(), "Caddyfile", ":8080 {\n reverse_proxy localhost:3000\n}\n")
	snap := Snapshot{Complete: true, ServicesState: "complete", Processes: []Process{{PID: 10, Name: "caddy", Args: []string{"caddy", "run", "--config", config}}, {PID: 20, Name: "portal.exe", Args: []string{"portal", "--password", "PRIVATE_RUNTIME_TOKEN"}}, {PID: 30, Name: "node"}}, Listeners: []Listener{{Address: "127.0.0.1", Port: 8080, PID: 10}, {Address: "127.0.0.1", Port: 3000, PID: 20}, {Address: "127.0.0.1", Port: 4000, PID: 30}, {Address: "127.0.0.1", Port: 5000, PID: 99}}, Services: []Service{{Name: "Caddy", Manager: "test", PID: 10, State: "running", Engine: "caddy"}, {Name: "old-nginx", Manager: "test", State: "stopped", Executable: "nginx", Args: []string{"nginx", "--password", "PRIVATE_SERVICE_TOKEN"}}}}
	r, err := Discover(context.Background(), Options{NoScan: true, Configs: []ConfigInput{{Engine: "caddy", Path: config}}, Collector: fixedCollector{snapshot: snap}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Servers) != 4 || len(r.Sites) != 1 || r.Sites[0].Runtime != "listener_observed" {
		t.Fatalf("servers=%+v sites=%+v", r.Servers, r.Sites)
	}
	if len(r.Services) != 2 || r.Services[1].State != "stopped" {
		t.Fatalf("services=%+v", r.Services)
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), "PRIVATE_") {
		t.Fatal("argument secret leaked")
	}
	for _, s := range r.Servers {
		if s.Engine == "unknown" && s.State != "listener_observed" {
			t.Fatal("unknown listener disappeared")
		}
	}
}

func TestServiceManagerCorpus(t *testing.T) {
	data, err := os.ReadFile("../testdata/services/systemd-show.txt")
	if err != nil {
		t.Fatal(err)
	}
	items := parseSystemdShow(string(data))
	if len(items) != 3 || items[0].Engine != "caddy" || items[0].PID != 2240 || items[1].State != "inactive" || items[1].PID != 0 || items[2].Executable != "/opt/portal/server" {
		t.Fatalf("%+v", items)
	}
	encoded, _ := json.Marshal(items)
	if strings.Contains(string(encoded), "PRIVATE_SERVICE_TOKEN") {
		t.Fatal("ExecStart secret leaked")
	}
	data, err = os.ReadFile("../testdata/services/launchctl-list.txt")
	if err != nil {
		t.Fatal(err)
	}
	items = parseLaunchctl(string(data))
	if len(items) != 2 || items[0].State != "running" || items[1].State != "loaded" || items[1].PID != 0 {
		t.Fatalf("%+v", items)
	}
	data, err = os.ReadFile("../testdata/services/windows-scm.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &items); err != nil {
		t.Fatal(err)
	}
	r, err := Discover(context.Background(), Options{NoScan: true, Configs: []ConfigInput{{Engine: "caddy", Path: filepath.Join(t.TempDir(), "missing")}}, Collector: fixedCollector{snapshot: Snapshot{Complete: true, Services: items, ServicesState: "complete"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Services) != 3 || len(r.Sites) != 0 {
		t.Fatal("registered services alone must not fabricate websites")
	}
}

func TestExtendedConfigArguments(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "custom.conf")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"caddy", []string{"caddy", "run", "--config", file}, file},
		{"caddy", []string{"caddy", "run", "--configuration", file}, ""},
		{"haproxy", []string{"haproxy", "-f", file}, file},
		{"traefik", []string{"traefik", "--configFile=" + file}, file},
		{"envoy", []string{"envoy", "--config-path", file}, file},
		{"iisexpress", []string{"iisexpress", "/config:" + file}, file},
		{"java", []string{"java", "-Dcatalina.base=" + dir}, filepath.Join(dir, "conf", "server.xml")},
		{"caddy", []string{"caddy", "run", "--config", "relative/Caddyfile"}, ""},
	} {
		p := Process{Name: tc.name, Args: tc.args}
		got, _ := processConfig(p)
		if got != tc.want {
			t.Errorf("%s: %q != %q", tc.name, got, tc.want)
		}
	}
}

func TestGlobalReadBudgetAndCancellation(t *testing.T) {
	root := t.TempDir()
	var inputs []ConfigInput
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("%d/Caddyfile", i)
		writeConfig(t, root, name, ":8080 {\n root * /srv/site\n}\n")
		inputs = append(inputs, ConfigInput{Engine: "caddy", Path: "/" + name})
	}
	r, err := Discover(context.Background(), Options{Root: root, Configs: inputs, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) != 2 || r.State != "partial" || !hasCode(r, "config_read") {
		t.Fatalf("sites=%d findings=%+v", len(r.Sites), r.Findings)
	}
	r, err = Discover(context.Background(), Options{Root: root, Configs: inputs, MaxTotalBytes: 75})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sites) > 2 || r.State != "partial" {
		t.Fatalf("unbounded multi-config read: sites=%d", len(r.Sites))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, err = Discover(ctx, Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if !hasCode(r, "discovery_timeout") || r.State != "partial" {
		t.Fatal("cancelled scan reported complete")
	}
}

func TestExtendedReportsRemainStable(t *testing.T) {
	opts := Options{Root: "../testdata/scan-root"}
	a, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Servers, b.Servers) || !reflect.DeepEqual(a.Artifacts, b.Artifacts) || !reflect.DeepEqual(a.Services, b.Services) {
		t.Fatal("unstable scan output")
	}
}

func FuzzCaddyParser(f *testing.F) {
	f.Add("http://example.test {\n root * /srv/site\n}\n")
	f.Add("{$DOMAIN} {\n import shared\n}\n")
	f.Add("{\n https_port 8443\n}\n:80\nfile_server")
	f.Add(":80 {\n root * /srv/\xa0\n}\n")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 32768 {
			t.Skip()
		}
		_, _ = caddyDirectives(s, "fuzz", 32)
	})
}

func FuzzStructuredParsers(f *testing.F) {
	f.Add([]byte("http: { routers: {} }"))
	f.Add([]byte("<Server><Service/></Server>"))
	f.Add([]byte("loop: &a [*a]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 32768 {
			t.Skip()
		}
		l, _ := newLoader(context.Background(), Options{})
		_ = structuredData(l, data, Source{"fuzz", 1})
		_ = readXML(l, data, Source{"fuzz", 1})
	})
}
