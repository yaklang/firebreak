package discovery

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

func inspectConfig(ctx context.Context, options Options, input ConfigInput) (Server, []Site, []Finding, error) {
	l, err := newLoader(ctx, options)
	if err != nil {
		return Server{}, nil, nil, err
	}
	name, err := l.resolve(input.Path, "")
	if err != nil {
		return Server{}, nil, nil, err
	}
	server := Server{ID: stableID(input.Engine, l.display(name)), Engine: input.Engine, ConfigPath: l.display(name),
		Processes: input.Processes, ConfigFiles: []ConfigFile{}, State: "configured"}
	if server.Processes == nil {
		server.Processes = []Process{}
	}
	if len(server.Processes) > 0 {
		server.State = "process_observed"
	}
	var sites []Site
	if input.Engine == "nginx" {
		nodes := l.nginxFile(name, filepath.Dir(name), 0)
		for _, n := range nodes {
			if n.name == "http" {
				sites = append(sites, nginxSites(l, server.ID, n.children)...)
			}
			if n.name == "stream" {
				l.issue("non_http_config", "info", "Nginx stream configuration is not a website.", n.source)
			}
		}
		// Explicit fragments are useful for offline inspection, but not evidence
		// that the main configuration actually includes them.
		for _, n := range nodes {
			if n.name == "server" {
				l.issue("standalone_fragment", "warning", "Server fragment supplied without its http/main include context.", n.source)
				sites = append(sites, nginxSites(l, server.ID, nodes)...)
				break
			}
		}
	} else if input.Engine == "apache" {
		base := filepath.Dir(name)
		if input.Prefix != "" {
			base, err = l.resolve(input.Prefix, "")
			if err != nil {
				return server, nil, nil, err
			}
		}
		env := &apacheContext{root: base, defines: map[string]string{}}
		nodes := l.apacheFile(name, env, 0)
		sites = apacheSites(l, server.ID, nodes)
	} else {
		sites = extendedSites(l, server, name)
	}
	server.Category = engineInfo(input.Engine).Category
	server.Detection = "configuration"
	sites = l.limitSites(sites)
	for i := range sites {
		completeSiteDetails(l, &sites[i])
	}
	server.ConfigFiles = l.configFiles()
	if len(server.ConfigFiles) == 0 {
		server.State = "config_unavailable"
	}
	return server, sites, l.findings, nil
}

func (l *loader) nginxFile(name, base string, depth int) []directive {
	data, real, err := l.read(name, depth)
	if err != nil {
		l.issue("config_read", "error", err.Error(), Source{l.display(name), 1})
		return nil
	}
	defer delete(l.stack, real)
	nodes, err := parseNginx(string(data), l.display(name), l.options.MaxDepth)
	if err != nil {
		l.issue("config_syntax", "error", err.Error(), Source{l.display(name), 1})
		return nil
	}
	var expand func([]directive) []directive
	expand = func(nodes []directive) []directive {
		var result []directive
		for _, n := range nodes {
			if n.name == "include" {
				if len(n.args) != 1 {
					l.issue("directive_arguments", "error", "include needs one path.", n.source)
					continue
				}
				for _, file := range l.includes(n.args[0], base, false, false, n.source) {
					result = append(result, l.nginxFile(file, base, depth+1)...)
				}
			} else {
				n.children = expand(n.children)
				result = append(result, n)
			}
		}
		return result
	}
	return expand(nodes)
}

func firstArg(n directive) string {
	if len(n.args) > 0 {
		return n.args[0]
	}
	return ""
}

func directValues(nodes []directive, key string) []string {
	var out []string
	for _, n := range nodes {
		if n.name == key {
			out = append(out, n.args...)
		}
	}
	return out
}

func lastValue(nodes []directive, key string) string {
	var value string
	for _, n := range nodes {
		if n.name == key {
			value = firstArg(n)
		}
	}
	return value
}

func inheritedValue(local, parent []directive, key string) string {
	if v := lastValue(local, key); v != "" {
		return v
	}
	return lastValue(parent, key)
}

func inheritedValues(local, parent []directive, key string) []string {
	if v := directValues(local, key); len(v) > 0 {
		return v
	}
	return directValues(parent, key)
}

func parseBinding(raw string, source Source, fallback int) (Binding, error) {
	b := Binding{Address: "0.0.0.0", Transport: "tcp", Source: source}
	if strings.HasPrefix(raw, "unix:") {
		b.Address = ""
		b.Transport = "unix"
		b.Socket = strings.TrimPrefix(raw, "unix:")
		return b, nil
	}
	if raw == "" || raw == "*" || raw == "_default_" {
		b.Port = fallback
		return b, nil
	}
	port := raw
	if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
		host, p, err := net.SplitHostPort(raw)
		if err != nil {
			if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
				host = strings.Trim(raw, "[]")
				p = strconv.Itoa(fallback)
			} else {
				return b, fmt.Errorf("invalid listen address")
			}
		}
		b.Address, port = host, p
		if host == "*" || host == "_default_" || host == "" {
			b.Address = "0.0.0.0"
		}
	} else if net.ParseIP(raw) != nil {
		b.Address = raw
		port = strconv.Itoa(fallback)
	}
	v, err := strconv.Atoi(port)
	if err != nil || v < 1 || v > 65535 {
		return b, fmt.Errorf("listen port must be a number from 1 to 65535")
	}
	b.Port = v
	return b, nil
}

// Route URLs can contain credentials, query tokens or fragments. They are not
// needed to associate a service and must never appear in discovery output.
func safeTarget(raw string) string {
	// Apache can combine a Unix socket with a second proxy URL.
	parts := strings.Split(raw, "|")
	for i, part := range parts {
		parts[i] = safeURL(part)
	}
	return strings.Join(parts, "|")
}

func safeURL(raw string) string {
	// Strip credentials even when variables make the URL unparsable by net/url.
	if start := strings.Index(raw, "://"); start >= 0 {
		start += 3
		end := len(raw)
		if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
			end = start + i
		}
		if at := strings.LastIndex(raw[start:end], "@"); at >= 0 {
			raw = raw[:start] + raw[start+at+1:]
		}
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

func nginxSites(l *loader, serverID string, nodes []directive) []Site {
	groups := map[string][]string{}
	globalUpstreamTLS := upstreamTLSDirectives(nodes)
	for _, n := range nodes {
		if n.name == "upstream" {
			for _, child := range n.children {
				if child.name == "server" && firstArg(child) != "" {
					groups[firstArg(n)] = append(groups[firstArg(n)], safeTarget(firstArg(child)))
				}
			}
		}
	}
	var sites []Site
	for _, n := range nodes {
		if n.name != "server" {
			continue
		}
		s := newSite("nginx", serverID, n.source)
		// More than one server block can legally occupy the same source line.
		s.ID = stableID(serverID, n.source.File, "nginx-block", strconv.Itoa(n.tokenIndex))
		for _, setting := range n.children {
			if setting.name == "set" && len(setting.args) == 2 {
				switch setting.args[0] {
				case "$firebreak_origin_id":
					s.ManagedRole, s.ManagedPlanID = "origin", setting.args[1]
				case "$firebreak_fallback_id":
					s.ManagedRole, s.ManagedPlanID = "fallback", setting.args[1]
				case "$firebreak_entry_id":
					s.ManagedRole, s.ManagedPlanID = "entry", setting.args[1]
				}
			}
		}
		s.Names = directValues(n.children, "server_name")
		if s.Names == nil {
			s.Names = []string{}
		}
		s.DocumentRoot = inheritedValue(n.children, nodes, "root")
		s.CertificateFiles = inheritedValues(n.children, nodes, "ssl_certificate")
		s.CertificateKeyFiles = inheritedValues(n.children, nodes, "ssl_certificate_key")
		s.HTTPSettings = configSettings(n.children, nodes, "http2", "http3", "ssl_prefer_server_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_stapling", "ssl_stapling_verify", "client_max_body_size", "proxy_read_timeout", "proxy_connect_timeout", "proxy_buffering", "proxy_cache", "resolver", "real_ip_header", "set_real_ip_from")
		for _, d := range n.children {
			if d.name != "listen" {
				continue
			}
			b, err := parseBinding(firstArg(d), d.source, 80)
			if err != nil {
				l.issue("listen_invalid", "error", err.Error(), d.source)
				continue
			}
			for _, arg := range d.args[1:] {
				if arg == "quic" {
					b.Transport = "udp"
				}
				if arg == "ssl" || arg == "quic" {
					b.TLS = true
				}
				if arg == "default_server" || arg == "default" {
					b.Default = true
				}
			}
			if inheritedValue(n.children, nodes, "ssl") == "on" {
				b.TLS = true
			}
			s.Bindings = append(s.Bindings, b)
		}
		if len(s.Bindings) == 0 && len(directValues(n.children, "listen")) == 0 {
			s.Bindings = append(s.Bindings, Binding{Address: "0.0.0.0", Transport: "tcp", Port: 80, Source: n.source})
			l.issue("implicit_listen", "warning", "No explicit listen; port 80 is a configuration default, not an observed socket (unprivileged nginx may default to 8000).", n.source)
		}
		for _, b := range s.Bindings {
			if b.TLS {
				s.TLSConfigurations = append(s.TLSConfigurations, *nginxTLS(n.children, nodes, n.source, "ssl_"))
				break
			}
		}
		var routes func([]directive, []directive, string, []string)
		routes = func(children, parent []directive, location string, conditions []string) {
			for _, d := range children {
				switch d.name {
				case "location":
					routes(d.children, overlayDirectives(parent, upstreamTLSDirectives(children)), strings.Join(d.args, " "), conditions)
				case "if", "limit_except":
					condition := d.name + " (conditional route)"
					s.Conditions = appendUnique(s.Conditions, condition)
					l.issue("conditional_route", "warning", "Conditional routing requires runtime/configuration review.", d.source)
					routes(d.children, overlayDirectives(parent, upstreamTLSDirectives(children)), location, append(conditions, condition))
				case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass":
					if firstArg(d) == "" {
						l.issue("directive_arguments", "error", "Upstream directive has no target.", d.source)
						continue
					}
					r := Route{Match: location, Kind: d.name, Target: safeTarget(firstArg(d)), Source: d.source}
					if strings.HasPrefix(r.Target, "https://") || strings.HasPrefix(r.Target, "grpcs://") {
						prefix := "proxy_ssl_"
						if d.name == "grpc_pass" {
							prefix = "grpc_ssl_"
						}
						r.TLS = nginxTLS(children, parent, d.source, prefix)
					}
					group := r.Target
					if u, err := url.Parse(r.Target); err == nil && u.Host != "" {
						group = u.Host
					}
					r.Endpoints = groups[group]
					if strings.Contains(r.Target, "$") {
						l.issue("dynamic_upstream", "warning", "Upstream depends on request variables; target retained as unresolved.", d.source)
					}
					s.Routes = append(s.Routes, r)
				case "return":
					if len(d.args) > 1 && strings.HasPrefix(d.args[0], "3") {
						s.Routes = append(s.Routes, Route{Match: location, Kind: "redirect", Target: safeTarget(d.args[1]), Source: d.source})
					}
				case "root", "alias":
					if location != "/" || d.name == "alias" {
						s.Routes = append(s.Routes, Route{Match: location, Kind: d.name, Target: firstArg(d), Source: d.source})
					}
				case "content_by_lua", "content_by_lua_block", "js_content":
					l.issue("scripted_route", "warning", "Scripted routing is not evaluated.", d.source)
				}
			}
		}
		routes(n.children, globalUpstreamTLS, "/", nil)
		sites = append(sites, s)
	}
	return sites
}

func appendUnique(items []string, value string) []string {
	for _, v := range items {
		if v == value {
			return items
		}
	}
	return append(items, value)
}
