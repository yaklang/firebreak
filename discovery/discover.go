package discovery

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var conventionalConfigs = []ConfigInput{
	{Engine: "nginx", Path: "/etc/nginx/nginx.conf"},
	{Engine: "nginx", Path: "/usr/local/nginx/conf/nginx.conf"},
	{Engine: "nginx", Path: "/usr/local/etc/nginx/nginx.conf"},
	{Engine: "nginx", Path: "/opt/homebrew/etc/nginx/nginx.conf"},
	{Engine: "apache", Path: "/etc/apache2/apache2.conf"},
	{Engine: "apache", Path: "/etc/httpd/conf/httpd.conf"},
	{Engine: "apache", Path: "/usr/local/apache2/conf/httpd.conf"},
	{Engine: "apache", Path: "/etc/apache2/httpd.conf"},
	{Engine: "apache", Path: "/opt/homebrew/etc/httpd/httpd.conf"},
	{Engine: "apache", Path: "/usr/local/etc/httpd/httpd.conf"},
	{Engine: "caddy", Path: "/etc/caddy/Caddyfile"},
	{Engine: "caddy", Path: "/usr/local/etc/caddy/Caddyfile"},
	{Engine: "haproxy", Path: "/etc/haproxy/haproxy.cfg"},
	{Engine: "traefik", Path: "/etc/traefik/traefik.yml"},
	{Engine: "traefik", Path: "/etc/traefik/traefik.yaml"},
	{Engine: "envoy", Path: "/etc/envoy/envoy.yaml"},
	{Engine: "tomcat", Path: "/etc/tomcat/server.xml"},
	{Engine: "lighttpd", Path: "/etc/lighttpd/lighttpd.conf"},
	{Engine: "litespeed", Path: "/usr/local/lsws/conf/httpd_config.conf"},
}

func Discover(ctx context.Context, options Options) (*Report, error) {
	opts := defaults(options)
	opts.budget = &readBudget{}
	if opts.Root != "" {
		opts.NoRuntime = true
	}
	if opts.ProbeHTTP && opts.NoRuntime {
		return nil, errors.New("HTTP probing requires live runtime collection; it cannot be used with --root or --no-runtime")
	}
	l, err := newLoader(ctx, opts)
	if err != nil {
		return nil, err
	}
	r := &Report{SchemaVersion: SchemaVersion, ObservedAt: time.Now().UTC(), State: "complete",
		Servers: []Server{}, Sites: []Site{}, Listeners: []Listener{}, Findings: []Finding{}, Services: []Service{}, Artifacts: []Artifact{}, ServicesState: "disabled", Scan: ScanCoverage{Roots: []string{}, State: "disabled"}}
	r.Host.Name, _ = os.Hostname()
	r.Host.OS, r.Host.Architecture = runtime.GOOS, runtime.GOARCH
	if !opts.NoRuntime {
		if addresses, e := net.InterfaceAddrs(); e == nil {
			for _, address := range addresses {
				if ip, _, e := net.ParseCIDR(address.String()); e == nil && ip.IsGlobalUnicast() {
					r.Host.Addresses = append(r.Host.Addresses, ip.String())
				}
			}
			sort.Strings(r.Host.Addresses)
		}
	}
	if opts.Root != "" {
		r.Host.Name, r.Host.OS, r.Host.Architecture = "offline-snapshot", "unknown", "unknown"
	}
	r.ID = stableID(r.Host.Name, r.ObservedAt.Format(time.RFC3339Nano))
	r.Containers = []Container{}
	r.ContainersState = "disabled"
	var snapshot Snapshot
	if !opts.NoRuntime {
		collector := opts.Collector
		if collector == nil {
			collector = HostCollector{NoServices: opts.NoServices, NoContainers: opts.NoContainers}
		}
		snapshot, err = collector.Collect(ctx)
		if err != nil {
			r.Findings = append(r.Findings, Finding{Code: "runtime_partial", Severity: "warning", Message: err.Error()})
		}
		r.RuntimeCollected = err == nil && snapshot.Complete
		r.Findings = append(r.Findings, snapshot.Findings...)
		r.Listeners = append(r.Listeners, snapshot.Listeners...)
		r.Services = append(r.Services, snapshot.Services...)
		r.Containers = append(r.Containers, snapshot.Containers...)
		r.ContainersState = snapshot.ContainersState
		if r.ContainersState == "" {
			r.ContainersState = "not_collected"
		}
		r.ServicesState = snapshot.ServicesState
		if r.ServicesState == "" {
			r.ServicesState = "not_collected"
		}
	}
	inputs := append([]ConfigInput{}, opts.Configs...)
	auto := len(inputs) == 0
	if auto {
		candidates := conventionalConfigs
		if runtime.GOOS == "windows" && opts.Root == "" {
			candidates = []ConfigInput{{Engine: "nginx", Path: `C:\nginx\conf\nginx.conf`}, {Engine: "apache", Path: `C:\Apache24\conf\httpd.conf`}}
			win := os.Getenv("SystemRoot")
			if win == "" {
				win = `C:\Windows`
			}
			candidates = append(candidates, ConfigInput{Engine: "iis", Path: win + `\System32\inetsrv\config\applicationHost.config`}, ConfigInput{Engine: "caddy", Path: `C:\Caddy\Caddyfile`})
		}
		for _, c := range candidates {
			name, err := l.resolve(c.Path, "")
			if err == nil {
				if _, err := os.Stat(name); err == nil {
					inputs = append(inputs, c)
				} else if !errors.Is(err, os.ErrNotExist) {
					r.Findings = append(r.Findings, Finding{Code: "config_stat", Severity: "warning", Message: err.Error(), Source: Source{c.Path, 1}})
				}
			}
		}
	}
	if !opts.NoScan && (auto || len(opts.ScanDirs) > 0) {
		discovered, artifacts, coverage := scanDirectories(l, snapshot)
		inputs = append(inputs, discovered...)
		r.Artifacts, r.Scan = artifacts, coverage
		fileServices, serviceInputs := inspectServiceArtifacts(l, artifacts)
		r.Services = append(r.Services, fileServices...)
		inputs = append(inputs, serviceInputs...)
		r.Findings = append(r.Findings, l.findings...)
	}
	if auto {
		for _, service := range snapshot.Services {
			if service.Engine == "" {
				continue
			}
			if path, prefix := serviceConfig(service); path != "" {
				inputs = append(inputs, ConfigInput{Engine: service.Engine, Path: path, Prefix: prefix})
			}
		}
	}
	inputs = attachProcesses(l, r, snapshot, inputs, auto)
	inputs = mergeInputs(l, inputs)
	seenInputs := map[string]bool{}
	for _, input := range inputs {
		name, err := l.resolve(input.Path, "")
		if err != nil {
			return nil, err
		}
		key := input.Engine + ":" + name
		if seenInputs[key] {
			continue
		}
		seenInputs[key] = true
		server, sites, findings, err := inspectConfig(ctx, opts, input)
		if err != nil {
			return nil, err
		}
		r.Servers = append(r.Servers, server)
		r.Sites = append(r.Sites, sites...)
		r.Findings = append(r.Findings, findings...)
	}
	if ctx.Err() != nil {
		r.Findings = append(r.Findings, Finding{Code: "discovery_timeout", Severity: "warning", Message: ctx.Err().Error()})
	}
	correlate(r, snapshot)
	uniqueSites := make([]Site, 0, len(r.Sites))
	siteIDs := map[string]bool{}
	for _, site := range r.Sites {
		if siteIDs[site.ID] {
			r.Findings = append(r.Findings, Finding{Code: "duplicate_site_source", Severity: "warning", Message: "The same site block was included more than once; inspect effective server configuration.", Source: site.Source})
			continue
		}
		siteIDs[site.ID] = true
		uniqueSites = append(uniqueSites, site)
	}
	r.Sites = uniqueSites
	if opts.ProbeHTTP {
		probeListeners(ctx, r, opts)
	}
	if len(inputs) == 0 {
		r.Findings = append(r.Findings, Finding{Code: "no_config_found", Severity: "info", Message: "No supported main configuration found in the inspected scope. Use --scan-dir or --config engine=path for custom installations."})
	}
	if !opts.NoRuntime && !r.RuntimeCollected {
		r.State = "partial"
	}
	for _, f := range r.Findings {
		if f.Severity == "error" || f.Severity == "warning" {
			r.State = "partial"
		}
	}
	sort.Slice(r.Services, func(i, j int) bool {
		a, b := r.Services[i], r.Services[j]
		return a.Manager+":"+a.Name < b.Manager+":"+b.Name
	})
	sort.Slice(r.Servers, func(i, j int) bool { return r.Servers[i].ID < r.Servers[j].ID })
	sort.Slice(r.Sites, func(i, j int) bool { return r.Sites[i].ID < r.Sites[j].ID })
	sort.Slice(r.Listeners, func(i, j int) bool {
		a, b := r.Listeners[i], r.Listeners[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.PID < b.PID
	})
	// Remove duplicate diagnostics from worker processes and repeated contexts.
	seenFindings := map[string]bool{}
	findings := []Finding{}
	for _, f := range r.Findings {
		key := strings.Join([]string{f.Code, f.Message, f.Source.File, strconv.Itoa(f.Source.Line)}, "\x00")
		if !seenFindings[key] {
			findings = append(findings, f)
			seenFindings[key] = true
		}
	}
	r.Findings = findings
	r.WebsiteState = websiteCoverage(r, !opts.NoRuntime)
	return r, nil
}

// Website coverage describes configured entrances and socket observation. A
// conditional location or bounded search for other host software does not
// invalidate already read virtual hosts and listeners.
func websiteCoverage(report *Report, live bool) string {
	if !live {
		return report.State
	}
	if !report.RuntimeCollected {
		return "partial"
	}
	for _, finding := range report.Findings {
		if finding.Severity != "error" && finding.Severity != "warning" {
			continue
		}
		switch finding.Code {
		case "scan_limited", "scan_read", "unit_multiple_commands", "unit_syntax", "conditional_route":
		default:
			return "partial"
		}
	}
	for _, server := range report.Servers {
		if len(server.Processes) != 0 && engineInfo(server.Engine).ConfigSupport == "static-sites" && len(server.ConfigFiles) == 0 {
			return "partial"
		}
	}
	if report.State == "partial" {
		for _, site := range report.Sites {
			if site.Kind == "website" && site.ManagedRole != "origin" && site.ManagedRole != "fallback" && len(site.ObservedPIDs) > 0 {
				return "complete"
			}
		}
	}
	return report.State
}
