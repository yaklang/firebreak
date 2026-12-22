package discovery

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var configNames = map[string]string{
	"nginx.conf": "nginx", "apache2.conf": "apache", "httpd.conf": "apache", "caddyfile": "caddy", "caddy.json": "caddy",
	"haproxy.cfg": "haproxy", "haproxy.conf": "haproxy", "traefik.yml": "traefik", "traefik.yaml": "traefik", "traefik.json": "traefik", "traefik.toml": "traefik",
	"envoy.yaml": "envoy", "envoy.yml": "envoy", "envoy.json": "envoy", "applicationhost.config": "iis", "server.xml": "tomcat",
	"lighttpd.conf": "lighttpd", "httpd_config.conf": "litespeed", "httpd_config.xml": "litespeed", "unit.json": "unit", "default.vcl": "varnish", "squid.conf": "squid", "kong.conf": "kong", "hitch.conf": "hitch", "h2o.conf": "h2o", "cherokee.conf": "cherokee", "angie.conf": "angie",
}

var skippedDirs = map[string]bool{
	".git": true, ".svn": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	".ssh": true, ".aws": true, ".azure": true, ".gnupg": true, ".cache": true, "cache": true, "caches": true, "logs": true, "log": true,
	"proc": true, "sys": true, "dev": true, "lost+found": true, "$recycle.bin": true, "system volume information": true,
	"testdata": true, "fixtures": true, ".data": true, ".tools": true, "coverage": true, "test-results": true, "playwright-report": true, ".next": true, ".nuxt": true,
}

func artifactKind(name string) string {
	switch name {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return "compose"
	case "package.json":
		return "node-project"
	case "pyproject.toml", "requirements.txt", "gunicorn.conf.py", "uwsgi.ini":
		return "python-project"
	case "gemfile", "puma.rb":
		return "ruby-project"
	case "pom.xml", "build.gradle", "application.properties", "application.yml", "application.yaml":
		return "java-project"
	case "appsettings.json", "web.config":
		return "dotnet-project"
	case "dockerfile", "containerfile":
		return "container-build"
	case "supervisord.conf":
		return "supervisor"
	}
	if strings.HasSuffix(name, ".service") {
		return "systemd-unit"
	}
	if strings.HasSuffix(name, ".socket") {
		return "systemd-socket"
	}
	if strings.HasSuffix(name, ".plist") {
		return "launchd-plist"
	}
	return ""
}

func scanRoots(l *loader, snapshot Snapshot) []string {
	if len(l.options.ScanDirs) > 0 {
		return l.options.ScanDirs
	}
	if l.root != "" {
		return []string{l.root}
	}
	roots := []string{"/etc", "/opt", "/srv", "/usr/local/etc", "/usr/local/nginx/conf", "/usr/local/apache2/conf", "/usr/local/lsws/conf", "/var/www", "/Library/LaunchDaemons", "/opt/homebrew/etc", "/usr/lib/systemd/system", "/lib/systemd/system"}
	if runtime.GOOS == "windows" {
		win := os.Getenv("SystemRoot")
		if win == "" {
			win = `C:\Windows`
		}
		roots = []string{`C:\nginx`, `C:\Apache24`, `C:\Caddy`, `C:\inetpub`, filepath.Join(win, "System32", "inetsrv", "config")}
	}
	for _, p := range snapshot.Processes {
		category := engineInfo(serverEngine(p)).Category
		if category != "gateway" && category != "application" {
			continue
		}
		for _, dir := range []string{p.WorkingDirectory, filepath.Dir(p.Executable)} {
			if dir != "" && dir != "." && filepath.IsAbs(dir) && filepath.Dir(dir) != dir {
				roots = append(roots, dir)
			}
		}
	}
	return roots
}

// scanDirectories reads directory entries in bounded batches, never the contents
// of arbitrary files. Symlinks/junctions are not followed during traversal.
func scanDirectories(l *loader, snapshot Snapshot) ([]ConfigInput, []Artifact, ScanCoverage) {
	c := ScanCoverage{Roots: []string{}, State: "complete"}
	var inputs []ConfigInput
	artifacts := []Artifact{}
	seen := map[string]bool{}
	var visit func(string, int)
	visit = func(dir string, depth int) {
		if c.Truncated {
			return
		}
		if err := l.ctx.Err(); err != nil {
			c.Truncated = true
			l.issue("scan_cancelled", "warning", err.Error(), Source{l.display(dir), 1})
			return
		}
		f, err := os.Open(dir)
		if err != nil {
			l.issue("scan_read", "warning", err.Error(), Source{l.display(dir), 1})
			c.State = "partial"
			return
		}
		defer f.Close()
		for {
			remaining := l.options.ScanMaxEntries - c.Entries
			if remaining <= 0 {
				c.Truncated = true
				return
			}
			n := 128
			if remaining < n {
				n = remaining
			}
			entries, err := f.ReadDir(n)
			for _, e := range entries {
				if l.ctx.Err() != nil {
					c.Truncated = true
					return
				}
				c.Entries++
				path := filepath.Join(dir, e.Name())
				lower := strings.ToLower(e.Name())
				if e.Type()&os.ModeSymlink != 0 {
					c.SkippedSymlinks++
					continue
				}
				if e.IsDir() {
					if skippedDirs[lower] {
						c.SkippedDirectories++
						continue
					}
					if depth >= l.options.ScanDepth {
						c.DepthLimited++
						continue
					}
					visit(path, depth+1)
					if c.Truncated {
						return
					}
					continue
				}
				if !e.Type().IsRegular() {
					continue
				}
				engine, kind := configNames[lower], artifactKind(lower)
				if engine == "" && kind == "" {
					continue
				}
				if c.Candidates >= l.options.ScanMaxConfigs {
					c.Truncated = true
					return
				}
				c.Candidates++
				if engine != "" {
					inputs = append(inputs, ConfigInput{Engine: engine, Path: path})
				} else {
					artifacts = append(artifacts, Artifact{Kind: kind, Path: l.display(path), State: "candidate"})
				}
			}
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				l.issue("scan_read", "warning", err.Error(), Source{l.display(dir), 1})
				c.State = "partial"
				return
			}
		}
	}
	for _, requested := range scanRoots(l, snapshot) {
		if c.Truncated {
			break
		}
		dir, err := l.resolve(requested, "")
		if err != nil {
			l.issue("scan_root", "warning", err.Error(), Source{requested, 1})
			c.State = "partial"
			continue
		}
		// Explicit roots may themselves be symlinks, but the resolved root must
		// remain inside the offline boundary. Descendant symlinks are skipped.
		dir, err = l.checked(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) || len(l.options.ScanDirs) > 0 {
				l.issue("scan_root", "warning", err.Error(), Source{requested, 1})
				c.State = "partial"
			}
			continue
		}
		if seen[dir] {
			continue
		}
		seen[dir] = true
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			l.issue("scan_root", "warning", "Scan root is not an accessible directory.", Source{requested, 1})
			c.State = "partial"
			continue
		}
		c.Roots = append(c.Roots, l.display(dir))
		visit(dir, 0)
	}
	if c.Truncated || c.DepthLimited > 0 {
		c.State = "partial"
		l.issue("scan_limited", "warning", "Directory scan reached an entry, candidate, depth or time limit; only the recorded scope was inspected.", Source{})
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].Path < inputs[j].Path })
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Path < artifacts[j].Path })
	return inputs, artifacts, c
}
