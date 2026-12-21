package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBoundedIncludeEnumeration(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "many")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1200; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%04d.conf", i)), []byte("# real directory pressure, synthetic workload\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := newLoader(context.Background(), Options{Root: root, MaxIncludeEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	_ = l.includes("many/*.conf", root, false, false, Source{})
	if l.options.budget.includeEntries > 64 || !hasFinding(l.findings, "include_glob") {
		t.Fatalf("unbounded enumeration: %+v %+v", l.options.budget, l.findings)
	}
	// Repeated glob calls must share the same budget rather than reset it.
	_ = l.includes("many/*.conf", root, false, false, Source{})
	if l.options.budget.includeEntries > 64 {
		t.Fatal("budget reset")
	}
}

func TestSnapshotRootAlias(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	alias := filepath.Join(base, "alias")
	if e := os.Mkdir(real, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(real, "nginx.conf"), []byte("events {} http {server {listen 8080;server_name alias.test;}}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(real, alias); e != nil {
		t.Skip("symlink creation unavailable: ", e)
	}
	r, e := Discover(context.Background(), Options{Root: alias, NoScan: true, Configs: []ConfigInput{{Engine: "nginx", Path: filepath.Join(alias, "nginx.conf")}}})
	if e != nil {
		t.Fatal(e)
	}
	if r.State != "complete" || len(r.Sites) != 1 || r.Sites[0].Source.File != "/nginx.conf" {
		t.Fatalf("aliased root mapped twice: %+v", r.Findings)
	}
}
func TestBoundedDirectoryOnlyIncludes(t *testing.T) {
	root := t.TempDir()
	name := root
	for i := 0; i < 45; i++ {
		name = filepath.Join(name, "d")
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := newLoader(context.Background(), Options{Root: root, MaxDepth: 8})
	_ = l.includes(root, root, false, true, Source{})
	if !hasFinding(l.findings, "include_read") || l.options.budget.includeEntries > 10 {
		t.Fatal("empty directories escaped depth limit")
	}
}

func TestNestedIncludeEntryBudget(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 12; i++ {
		d := filepath.Join(root, fmt.Sprint(i))
		os.Mkdir(d, 0700)
		for j := 0; j < 12; j++ {
			os.WriteFile(filepath.Join(d, fmt.Sprint(j)+".conf"), nil, 0600)
		}
	}
	l, _ := newLoader(context.Background(), Options{Root: root, MaxIncludeEntries: 20})
	_ = l.includes(root, root, false, true, Source{})
	if l.options.budget.includeEntries > 20 || !hasFinding(l.findings, "include_read") {
		t.Fatalf("nested visits overspent budget: %+v", l.options.budget)
	}
}
func TestBoundedExpandedOrigins(t *testing.T) {
	var b strings.Builder
	b.WriteString("events {} http { upstream pool { ")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "server 127.0.0.1:%d;", 10000+i)
	}
	b.WriteString("}")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&b, "server {listen %d; server_name s%d.test; location / {proxy_pass http://pool;} }", 20000+i, i)
	}
	b.WriteString("}")
	root := t.TempDir()
	name := filepath.Join(root, "nginx.conf")
	if err := os.WriteFile(name, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Discover(context.Background(), Options{Root: root, NoScan: true, Configs: []ConfigInput{{Engine: "nginx", Path: name}}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(r.Findings, "origin_limit") || r.State != "partial" {
		t.Fatal("expansion must be explicitly incomplete")
	}
	references, origins := 0, 0
	for _, s := range r.Sites {
		for _, r := range s.Routes {
			references += len(r.Endpoints)
			origins += len(r.Origins)
		}
	}
	if references > 20000 || origins > 20000 {
		t.Fatalf("unbounded serialized fanout: %d/%d", references, origins)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 24<<20 {
		t.Fatal("report expansion too large")
	}
}
func TestDiagnosticAndTokenLimits(t *testing.T) {
	l, _ := newLoader(context.Background(), Options{})
	for i := 0; i < 10000; i++ {
		l.issue("bad", "error", "bad", Source{Line: i})
	}
	if len(l.findings) != 256 || !hasFinding(l.findings, "findings_limit") {
		t.Fatal("unbounded findings")
	}
	if _, err := nginxTokens(strings.Repeat("a;", 100001)); err == nil {
		t.Fatal("nginx token bound")
	}
	if _, err := caddyTokens(strings.Repeat("a\n", 100001)); err == nil {
		t.Fatal("caddy token bound")
	}
}

func TestApacheExpansionBombBounded(t *testing.T) {
	var config strings.Builder
	config.WriteString("Define v0 x\n")
	for i := 1; i <= 45; i++ {
		fmt.Fprintf(&config, "Define v%d ${v%d}${v%d}\n", i, i-1, i-1)
	}
	l, _ := newLoader(context.Background(), Options{})
	nodes, e := parseApache(config.String(), "stress.conf", 32)
	if e != nil {
		t.Fatal(e)
	}
	_ = l.expandApache(nodes, &apacheContext{defines: map[string]string{}}, 0)
	if !hasFinding(l.findings, "variable_expansion_limit") || l.options.budget.expandedBytes > 16<<20 {
		t.Fatal("exponential Define expansion was not bounded")
	}
}
func TestTOMLDepthAndStringPreflight(t *testing.T) {
	for _, input := range []string{"[" + strings.Repeat("nested.", 10000) + "end]\nx=1", "x=" + strings.Repeat("[", 10000) + "1" + strings.Repeat("]", 10000)} {
		l, _ := newLoader(context.Background(), Options{})
		if structuredData(l, []byte(input), Source{File: "stress.toml"}) != nil || !hasFinding(l.findings, "config_structure") {
			t.Fatal("TOML depth bomb not rejected")
		}
	}
	l, _ := newLoader(context.Background(), Options{})
	data := "x='''" + strings.Repeat("[{}]#..", 1000) + "'''"
	if structuredData(l, []byte(data), Source{File: "strings.toml"}) == nil {
		t.Fatal("string contents counted as structure")
	}
}
func TestCancellationAndSharedInputBudget(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, "nginx.conf")
	os.WriteFile(name, []byte("events {} http {server {listen 8080;}}"), 0600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	r, e := Discover(ctx, Options{Root: root, NoScan: true, Configs: []ConfigInput{{Engine: "nginx", Path: name}}})
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Sites) != 0 || r.State != "partial" || time.Since(start) > time.Second {
		t.Fatal("cancelled work proceeded")
	}
	var inputs []ConfigInput
	for i := 0; i < 20; i++ {
		n := filepath.Join(root, fmt.Sprintf("nginx%d.conf", i))
		os.WriteFile(n, []byte("events {} http {server {listen 8080;}}"), 0600)
		inputs = append(inputs, ConfigInput{Engine: "nginx", Path: n})
	}
	r, e = Discover(context.Background(), Options{Root: root, NoScan: true, Configs: inputs, MaxFiles: 3})
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Sites) != 3 || r.State != "partial" {
		t.Fatal("global file budget reset for each input")
	}
}
func TestConcurrentUpstreamIsolation(t *testing.T) {
	root := upstreamRoot(t)
	input := ConfigInput{Engine: "nginx", Path: filepath.Join(root, "raw/mastodon/mastodon/dist/nginx.conf")}
	_, expected, _, err := inspectConfig(context.Background(), Options{Root: root}, input)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 40; n++ {
				_, sites, _, err := inspectConfig(context.Background(), Options{Root: root}, input)
				if err != nil || !reflect.DeepEqual(sites, expected) {
					t.Error("concurrent inventory contamination")
					return
				}
			}
		}()
	}
	wg.Wait()
}
func TestRealConfigTruncations(t *testing.T) {
	files := []struct{ engine, path string }{{"nginx", "raw/mastodon/mastodon/dist/nginx.conf"}, {"caddy", "raw/caddyserver/dist/config/Caddyfile"}, {"haproxy", "raw/haproxy/haproxy/examples/basic-config-edge.cfg"}, {"traefik", "raw/traefik/traefik/integration/fixtures/https/https_tls_options.toml"}, {"envoy", "raw/envoyproxy/examples/tls/envoy-http-https.yaml"}, {"tomcat", "raw/apache/tomcat/conf/server.xml"}}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(upstreamRoot(t), f.path))
		if err != nil {
			t.Fatal(err)
		}
		for cut := 0; cut < len(data); cut += 17 {
			parseFuzzConfig(f.engine, data[:cut])
		}
	}
}
func parseFuzzConfig(engine string, data []byte) {
	l, _ := newLoader(context.Background(), Options{MaxDepth: 32})
	s := Server{ID: "fuzz", Engine: engine}
	src := Source{File: "fuzz.conf", Line: 1}
	switch engine {
	case "nginx":
		_, _ = parseNginx(string(data), src.File, 32)
	case "caddy":
		_ = caddySites(l, s, data, src)
	case "haproxy":
		_ = haproxySites(l, s, data, src)
	case "traefik":
		src.File = "fuzz.toml"
		_ = traefikSites(l, s, data, src)
	case "envoy":
		src.File = "fuzz.yaml"
		_ = envoySites(l, s, data, src)
	case "tomcat":
		_ = xmlSites(l, s, data, src)
	}
}
func FuzzRealConfigFormats(f *testing.F) {
	for _, file := range upstreamManifest(f) {
		engine := upstreamEngine(file)
		if engine == "apache" || engine == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(upstreamRoot(f), file.LocalPath))
		if err != nil {
			f.Fatal(err)
		}
		if len(data) < 65536 {
			f.Add(engine, data)
		}
	}
	f.Fuzz(func(t *testing.T, engine string, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		parseFuzzConfig(engine, data)
	})
}
func BenchmarkUpstreamDiscovery(b *testing.B) {
	root := upstreamRoot(b)
	for _, tc := range []struct{ engine, file string }{{"nginx", "raw/mastodon/mastodon/dist/nginx.conf"}, {"nginx", "raw/nextcloud/docker/.examples/docker-compose/insecure/mariadb/fpm/web/nginx.conf"}, {"haproxy", "raw/haproxy/haproxy/examples/basic-config-edge.cfg"}, {"traefik", "raw/traefik/traefik/integration/fixtures/https/https_tls_options.toml"}, {"envoy", "raw/envoyproxy/examples/tls/envoy-https-https.yaml"}} {
		b.Run(tc.engine+"/"+filepath.Base(tc.file), func(b *testing.B) {
			input := ConfigInput{Engine: tc.engine, Path: filepath.Join(root, tc.file)}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_, _, _, err := inspectConfig(context.Background(), Options{Root: root}, input)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
func BenchmarkListenerCorrelation(b *testing.B) {
	for _, size := range []int{1000, 10000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			r := Report{RuntimeCollected: true}
			snapshot := Snapshot{}
			for i := 0; i < size; i++ {
				id := fmt.Sprint(i)
				pid := int32(i + 1)
				r.Servers = append(r.Servers, Server{ID: id, Processes: []Process{{PID: pid}}})
				r.Sites = append(r.Sites, Site{ServerID: id, Bindings: []Binding{{Port: 10000 + i, Address: "127.0.0.1", Transport: "tcp"}}})
				r.Listeners = append(r.Listeners, Listener{PID: pid, Port: 10000 + i, Address: "127.0.0.1"})
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				correlate(&r, snapshot)
			}
		})
	}
}

func BenchmarkAdversarialConfiguration(b *testing.B) {
	var fanout strings.Builder
	fanout.WriteString("events {} http {upstream pool {")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&fanout, "server 127.0.0.1:%d;", 10000+i)
	}
	fanout.WriteString("}")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&fanout, "server {listen %d;location / {proxy_pass http://pool;}}", 20000+i)
	}
	fanout.WriteString("}")
	cases := []struct{ name, engine, file, data string }{
		{"fanout_600x600", "nginx", "nginx.conf", fanout.String()},
		{"unterminated_1MiB", "nginx", "nginx.conf", "root \"" + strings.Repeat("x", 1<<20)},
		{"token_limit", "nginx", "nginx.conf", strings.Repeat("a;", 110000)},
		{"oversize_2MiB", "nginx", "nginx.conf", strings.Repeat("x", (2<<20)+1)},
		{"toml_depth_10000", "traefik", "traefik.toml", "x=" + strings.Repeat("[", 10000) + "1" + strings.Repeat("]", 10000)},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			root := b.TempDir()
			file := filepath.Join(root, tc.file)
			if e := os.WriteFile(file, []byte(tc.data), 0600); e != nil {
				b.Fatal(e)
			}
			opts := Options{Root: root, NoScan: true, Configs: []ConfigInput{{Engine: tc.engine, Path: file}}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, e := Discover(context.Background(), opts)
				if e != nil {
					b.Fatal(e)
				}
				if r.State != "partial" {
					b.Fatal("stress input unexpectedly complete")
				}
				if _, e = json.Marshal(r); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
