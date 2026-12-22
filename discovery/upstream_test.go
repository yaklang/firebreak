package discovery

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type upstreamFile struct {
	Repository, Commit, Path, LocalPath, SHA256, GitBlobSHA1, Transformation, SourceSHA256 string
	Bytes                                                                                  int
	SourceStartLine, SourceEndLine                                                         int
}

func upstreamManifest(t testing.TB) []upstreamFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(upstreamRoot(t), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Files []upstreamFile }
	if err = json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m.Files
}
func upstreamRoot(t testing.TB) string {
	t.Helper()
	dir := os.Getenv("FIREBREAK_UPSTREAM_FIXTURES")
	if dir == "" {
		t.Skip("set FIREBREAK_UPSTREAM_FIXTURES for the separately licensed upstream corpus")
	}
	p, e := filepath.Abs(dir)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func upstreamEngine(f upstreamFile) string {
	if f.Transformation == "verbatim fenced block" {
		if strings.Contains(f.LocalPath, "nginx") {
			return "nginx"
		}
		return "apache"
	}
	name := filepath.Base(f.Path)
	if strings.HasPrefix(strings.ToLower(name), "license") || strings.HasSuffix(name, ".service") || strings.Contains(f.Path, "systemd") || name == "README.md" {
		return ""
	}
	switch f.Repository {
	case "mastodon/mastodon", "minio/minio", "nextcloud/docker", "jitsi/docker-jitsi-meet":
		return "nginx"
	case "caddyserver/dist":
		return "caddy"
	case "traefik/traefik":
		return "traefik"
	case "envoyproxy/examples":
		return "envoy"
	case "haproxy/haproxy":
		return "haproxy"
	case "apache/httpd":
		return "apache"
	case "apache/tomcat":
		return "tomcat"
	}
	return ""
}
func readUpstream(t testing.TB, engine, file string) ([]Site, []Finding) {
	t.Helper()
	root := upstreamRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, sites, findings, err := inspectConfig(ctx, Options{Root: root}, ConfigInput{Engine: engine, Path: filepath.Join(root, file)})
	if err != nil {
		t.Fatal(err)
	}
	return sites, findings
}
func TestUpstreamProvenance(t *testing.T) {
	root := upstreamRoot(t)
	for _, f := range upstreamManifest(t) {
		t.Run(f.LocalPath, func(t *testing.T) {
			if len(f.Commit) != 40 || f.Repository == "" {
				t.Fatal("Missing pinned provenance")
			}
			data, err := os.ReadFile(filepath.Join(root, f.LocalPath))
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.Sum256(data)
			if hex.EncodeToString(h[:]) != f.SHA256 || len(data) != f.Bytes {
				t.Fatal("Archived content differs from pinned manifest")
			}
			if f.GitBlobSHA1 != "" && f.Transformation == "none" {
				h := sha1.New()
				fmt.Fprintf(h, "blob %d%c", len(data), 0)
				h.Write(data)
				if hex.EncodeToString(h.Sum(nil)) != f.GitBlobSHA1 {
					t.Fatal("Not the exact upstream Git blob")
				}
			}
			if f.Transformation == "verbatim fenced block" {
				source, err := os.ReadFile(filepath.Join(root, "raw", f.Repository, f.Path))
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(source)
				if hex.EncodeToString(h[:]) != f.SourceSHA256 {
					t.Fatal("Extraction source mismatch")
				}
				lines := strings.Split(string(source), "\n")
				excerpt := strings.Join(lines[f.SourceStartLine-1:f.SourceEndLine], "\n") + "\n"
				if excerpt != string(data) {
					t.Fatal("Extracted block was modified")
				}
			}
		})
	}
}
func TestUpstreamAllConfigurationsStable(t *testing.T) {
	for _, f := range upstreamManifest(t) {
		engine := upstreamEngine(f)
		if engine == "" {
			continue
		}
		t.Run(f.LocalPath, func(t *testing.T) {
			sites, findings := readUpstream(t, engine, f.LocalPath)
			again, againFindings := readUpstream(t, engine, f.LocalPath)
			if !reflect.DeepEqual(sites, again) || !reflect.DeepEqual(findings, againFindings) {
				t.Fatal("Non-deterministic extraction")
			}
			encoded, err := json.Marshal(sites)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "-----BEGIN") || strings.Contains(string(encoded), "PRIVATE KEY") {
				t.Fatal("Inline certificate/key material leaked")
			}
			for _, s := range sites {
				if s.Runtime != "not_checked" {
					t.Fatal("Offline corpus must not claim runtime observation")
				}
			}
		})
	}
}

// Expectations below were read from the pinned source, never generated from
// parser output. Missing deployment includes deliberately remain diagnostics.
func TestUpstreamSemanticExpectations(t *testing.T) {
	t.Run("Mastodon domains upstream groups and TLS", func(t *testing.T) {
		sites, _ := readUpstream(t, "nginx", "raw/mastodon/mastodon/dist/nginx.conf")
		if len(sites) != 2 {
			t.Fatalf("sites=%d", len(sites))
		}
		var secure *Site
		for i := range sites {
			if !slices.Contains(sites[i].Names, "example.com") {
				t.Fatal("domain missing")
			}
			if len(sites[i].TLSConfigurations) > 0 {
				secure = &sites[i]
			}
		}
		if secure == nil || !reflect.DeepEqual(secure.TLSConfigurations[0].ProtocolPolicy, []string{"TLSv1.2", "TLSv1.3"}) {
			t.Fatal("TLS protocol inheritance")
		}
		if len(secure.CertificateFiles) != 0 {
			t.Fatal("Commented certificates must not become active")
		}
		var addresses []string
		for _, r := range secure.Routes {
			for _, o := range r.Origins {
				addresses = append(addresses, o.Address)
				if o.Resolution != "literal" {
					t.Fatal("loopback origin not resolved")
				}
			}
		}
		for _, a := range []string{"127.0.0.1:3000", "127.0.0.1:4000"} {
			if !slices.Contains(addresses, a) {
				t.Fatalf("missing %s", a)
			}
		}
	})
	t.Run("MinIO two services eight backend references", func(t *testing.T) {
		sites, findings := readUpstream(t, "nginx", "raw/minio/minio/docs/orchestration/docker-compose/nginx.conf")
		if len(sites) != 2 {
			t.Fatalf("sites=%d", len(sites))
		}
		for i, s := range sites {
			if len(s.Routes) != 1 || len(s.Routes[0].Origins) != 4 {
				t.Fatalf("origins %+v", s.Routes)
			}
			if s.Bindings[0].Port != 9000+i {
				t.Fatal("service port")
			}
			for _, o := range s.Routes[0].Origins {
				if o.Resolution != "dns_required" || o.Port != 9000+i {
					t.Fatal("origin DNS/port")
				}
			}
		}
		if !hasFinding(findings, "include_missing") {
			t.Fatal("Missing deployment include must be explicit")
		}
	})
	t.Run("Nextcloud FastCGI origin", func(t *testing.T) {
		sites, _ := readUpstream(t, "nginx", "raw/nextcloud/docker/.examples/docker-compose/insecure/mariadb/fpm/web/nginx.conf")
		if len(sites) != 1 {
			t.Fatal(len(sites))
		}
		found := false
		for _, r := range sites[0].Routes {
			for _, o := range r.Origins {
				if o.Host == "app" && o.Port == 9000 && o.Scheme == "fastcgi" {
					found = true
				}
			}
		}
		if !found {
			t.Fatal("missing app FastCGI origin")
		}
	})
	t.Run("OpenProject original Nginx and Apache excerpts", func(t *testing.T) {
		for _, c := range []struct{ engine, file string }{{"apache", "extracted/openproject-apache-291.conf"}, {"nginx", "extracted/openproject-nginx-324.conf"}} {
			sites, _ := readUpstream(t, c.engine, c.file)
			if len(sites) != 2 {
				t.Fatal(c, len(sites))
			}
			secure := sites[1]
			if len(secure.TLSConfigurations) != 1 || secure.TLSConfigurations[0].Certificates[0].Certificate != "/etc/ssl/crt/server.crt" {
				t.Fatal("TLS cert path")
			}
			if secure.Routes[0].Origins[0].Host != "127.0.0.1" || secure.Routes[0].Origins[0].Port != 8080 {
				t.Fatal("proxy origin")
			}
		}
	})
	t.Run("Traefik real TOML options", func(t *testing.T) {
		sites, findings := readUpstream(t, "traefik", "raw/traefik/traefik/integration/fixtures/https/https_tls_options.toml")
		if len(sites) != 5 {
			t.Fatal(len(sites))
		}
		versions := map[string]string{"foo": "VersionTLS11", "bar": "VersionTLS12", "baz": "VersionTLS11"}
		for _, s := range sites {
			tls := s.TLSConfigurations[0]
			if v, ok := versions[tls.Options]; ok && tls.MinVersion != v {
				t.Fatal("wrong per-router options")
			}
			if len(s.Routes) != 1 || len(s.Routes[0].Origins) != 1 {
				t.Fatal("missing origin")
			}
		}
		if !hasFinding(findings, "tls_options_unresolved") {
			t.Fatal("unknown options silently accepted")
		}
	})
	t.Run("Envoy downstream inline keys and upstream TLS13", func(t *testing.T) {
		sites, _ := readUpstream(t, "envoy", "raw/envoyproxy/examples/tls/envoy-https-https.yaml")
		if len(sites) != 1 {
			t.Fatal(len(sites))
		}
		s := sites[0]
		if !s.TLSConfigurations[0].Certificates[0].InlineKey {
			t.Fatal("inline key presence missing")
		}
		r := s.Routes[0]
		if r.TLS == nil || r.TLS.MinVersion != "TLSv1_3" || r.TLS.MaxVersion != "TLSv1_3" {
			t.Fatal("upstream TLS missing")
		}
		if r.Origins[0].Host != "service-https" || r.Origins[0].Port != 443 {
			t.Fatal("upstream endpoint")
		}
	})
	t.Run("HAProxy build conditional and global TLS", func(t *testing.T) {
		sites, findings := readUpstream(t, "haproxy", "raw/haproxy/haproxy/examples/basic-config-edge.cfg")
		if len(sites) != 2 {
			t.Fatal(len(sites))
		}
		s := sites[1]
		if len(s.Bindings) != 2 || len(s.Routes[0].Origins) != 4 {
			t.Fatal("conditional QUIC or backend expansion")
		}
		if !slices.Contains(s.TLSConfigurations[0].ProtocolPolicy, "no-tlsv11") {
			t.Fatal("global TLS options missing")
		}
		if !hasFinding(findings, "conditional_config") {
			t.Fatal("conditional build not reported")
		}
	})
	t.Run("Caddy and Tomcat commented examples stay inactive", func(t *testing.T) {
		s, _ := readUpstream(t, "caddy", "raw/caddyserver/dist/config/Caddyfile")
		if len(s) != 1 || s[0].DocumentRoot != "/usr/share/caddy" || len(s[0].Routes) != 0 {
			t.Fatal("Caddy comments")
		}
		s, _ = readUpstream(t, "tomcat", "raw/apache/tomcat/conf/server.xml")
		if len(s) != 1 || !slices.Contains(s[0].Names, "localhost") || len(s[0].Bindings) != 1 || s[0].Bindings[0].Port != 8080 || s[0].Bindings[0].TLS {
			t.Fatal("Tomcat comments")
		}
	})
}
func hasFinding(findings []Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
