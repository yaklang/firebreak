package discovery

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Caddy braces are structural only when standalone. Placeholders stay tokens;
// newline ends a directive. Never expand environment variables or imports.
func caddyDirectives(data, file string, maxDepth int) ([]directive, error) {
	tokens, err := caddyTokens(data)
	if err != nil {
		return nil, err
	}
	pos := 0
	var parse func(int, bool) ([]directive, error)
	parse = func(depth int, nested bool) ([]directive, error) {
		if depth > maxDepth {
			return nil, fmt.Errorf("Caddy nesting limit")
		}
		var out []directive
		for pos < len(tokens) {
			if tokens[pos].control && tokens[pos].value == "\n" {
				pos++
				continue
			}
			if tokens[pos].control && tokens[pos].value == "}" {
				pos++
				if !nested {
					return nil, fmt.Errorf("unexpected closing brace")
				}
				return out, nil
			}
			n := directive{source: Source{file, tokens[pos].line}}
			var words []string
			for pos < len(tokens) && !tokens[pos].control {
				words = append(words, tokens[pos].value)
				pos++
			}
			if len(words) > 0 {
				n.name = words[0]
				n.args = words[1:]
			}
			if pos < len(tokens) && tokens[pos].value == "{" {
				pos++
				var err error
				n.children, err = parse(depth+1, true)
				if err != nil {
					return nil, err
				}
				if n.children == nil {
					n.children = []directive{}
				}
			} else if pos < len(tokens) && tokens[pos].value == "\n" {
				pos++
			} else if len(words) == 0 {
				return nil, fmt.Errorf("invalid Caddy directive")
			}
			out = append(out, n)
		}
		if nested {
			return nil, fmt.Errorf("unclosed Caddy block")
		}
		return out, nil
	}
	return parse(0, false)
}

func caddySites(l *loader, server Server, data []byte, source Source) []Site {
	nodes, err := caddyDirectives(string(data), source.File, l.options.MaxDepth)
	if err != nil {
		l.issue("config_syntax", "error", "Invalid Caddyfile structure.", source)
		return nil
	}
	// A single site can omit braces. The first line is its address list.
	var combined []directive
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		for n.children == nil && strings.HasSuffix(strings.Join(append([]string{n.name}, n.args...), " "), ",") && i+1 < len(nodes) {
			i++
			next := nodes[i]
			n.args = append(n.args, append([]string{next.name}, next.args...)...)
			n.children = next.children
		}
		combined = append(combined, n)
	}
	nodes = combined
	if len(nodes) > 1 && nodes[0].name != "" && nodes[0].children == nil && !strings.HasPrefix(nodes[0].name, "(") && nodes[0].name != "import" {
		nodes[0].children = nodes[1:]
		nodes = nodes[:1]
	}
	var sites []Site
	httpPort, httpsPort := "80", "443"
	for _, n := range nodes {
		if n.name == "" {
			for _, g := range n.children {
				if g.name == "http_port" {
					httpPort = firstArg(g)
				}
				if g.name == "https_port" {
					httpsPort = firstArg(g)
				}
			}
		}
	}
	for i, n := range nodes {
		if n.name == "" {
			for _, g := range n.children {
				if g.name == "auto_https" || g.name == "default_bind" {
					l.issue("caddy_global_override", "warning", "Global listener/HTTPS overrides require evaluation by Caddy; inferred bindings below may differ.", g.source)
				}
			}
			continue
		}
		if strings.HasPrefix(n.name, "(") || strings.HasPrefix(n.name, "&(") {
			continue
		}
		if n.name == "import" {
			l.issue("caddy_import", "warning", "Caddy imports/snippets are not expanded; supply a native JSON snapshot to include adapted routes.", n.source)
			continue
		}
		s := newSite("caddy", server.ID, n.source)
		s.ID = stableID(server.ID, "site", strconv.Itoa(i))
		for _, raw := range append([]string{n.name}, n.args...) {
			raw = strings.TrimSuffix(raw, ",")
			if raw == "" {
				continue
			}
			if strings.ContainsAny(raw, "${}") {
				l.issue("dynamic_binding", "warning", "Caddy address contains an unresolved placeholder.", n.source)
				continue
			}
			scheme := "https"
			parsed := raw
			if strings.HasPrefix(raw, ":") {
				scheme = "http"
				if raw == ":"+httpsPort {
					scheme = "https"
				}
				parsed = "0.0.0.0" + raw
			}
			if raw == "http://" || raw == "https://" {
				parsed = raw + "0.0.0.0"
			}
			if !strings.Contains(parsed, "://") {
				parsed = scheme + "://" + parsed
			}
			u, e := url.Parse(parsed)
			if e != nil || u.Hostname() == "" {
				l.issue("binding_invalid", "warning", "Invalid Caddy site address.", n.source)
				continue
			}
			port := u.Port()
			tls := u.Scheme != "http"
			if port == "" {
				port = httpsPort
				if !tls {
					port = httpPort
				}
			}
			if port == httpPort && !strings.HasPrefix(raw, "https://") {
				tls = false
			}
			host := u.Hostname()
			if host != "0.0.0.0" && host != "::" {
				s.Names = appendUnique(s.Names, host)
			}
			addBinding(l, &s, ":"+port, tls, n.source)
		}
		var walk func([]directive, string)
		walk = func(ds []directive, match string) {
			for _, d := range ds {
				args := d.args
				switch d.name {
				case "root":
					if len(args) > 0 {
						s.DocumentRoot = args[len(args)-1]
					}
				case "bind":
					for j := range s.Bindings {
						if len(args) > 0 {
							s.Bindings[j].Address = args[0]
							s.Bindings[j].AnyAddressFamily = false
						}
					}
					if len(args) > 1 {
						l.issue("caddy_multi_bind", "warning", "Additional Caddy bind addresses require JSON adaptation.", d.source)
					}
				case "tls":
					t := TLSConfig{Mode: "automatic", Source: d.source, Ciphers: directValues(d.children, "ciphers"), ALPN: directValues(d.children, "alpn")}
					if p := directValues(d.children, "protocols"); len(p) > 0 {
						t.MinVersion = p[0]
						if len(p) > 1 {
							t.MaxVersion = p[1]
						}
					}
					if len(args) == 1 && args[0] == "internal" {
						t.Resolver = "internal"
					}
					for _, c := range d.children {
						if c.name == "client_auth" {
							t.ClientAuth = lastValue(c.children, "mode")
							t.CAFiles = directValues(c.children, "trusted_ca_cert_file")
						}
					}
					if len(args) >= 2 {
						s.CertificateFiles = appendUnique(s.CertificateFiles, args[0])
						s.CertificateKeyFiles = appendUnique(s.CertificateKeyFiles, args[1])
						t.Mode = "terminate"
						t.Certificates = []CertificateReference{certificateRef(args[0], args[1])}
					}
					s.TLSConfigurations = append(s.TLSConfigurations, t)
				case "reverse_proxy", "php_fastcgi":
					m := match
					if len(args) > 0 && (strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "@")) {
						m = args[0]
						args = args[1:]
					}
					for _, target := range args {
						r := Route{Match: m, Kind: d.name, Target: safeTarget(target), Source: d.source}
						for _, transport := range d.children {
							if transport.name == "transport" && firstArg(transport) == "http" {
								for _, setting := range transport.children {
									if strings.HasPrefix(setting.name, "tls") {
										r.TLS = &TLSConfig{Mode: "originate", Source: transport.source, ServerName: lastValue(transport.children, "tls_server_name"), CAFiles: directValues(transport.children, "tls_trusted_ca_certs")}
										for _, x := range transport.children {
											if x.name == "tls_insecure_skip_verify" {
												b := false
												r.TLS.VerifyPeer = &b
											}
										}
										break
									}
								}
							}
						}
						s.Routes = append(s.Routes, r)
					}
				case "redir":
					if len(args) > 0 {
						s.Routes = append(s.Routes, Route{Match: match, Kind: "redirect", Target: safeTarget(args[0]), Source: d.source})
					}
				case "import", "invoke":
					l.issue("caddy_import", "warning", "Caddy imports/snippets are not expanded; routes may be incomplete.", d.source)
				case "handle", "handle_path", "route":
					next := match
					if len(args) > 0 {
						next = args[0]
					}
					walk(d.children, next)
					continue
				}
				if strings.HasPrefix(d.name, "@") {
					l.issue("conditional_route", "warning", "Named Caddy matcher conditions are retained without evaluating them.", d.source)
				}
			}
		}
		walk(n.children, "/")
		if len(s.TLSConfigurations) == 0 {
			for _, b := range s.Bindings {
				if b.TLS {
					s.TLSConfigurations = append(s.TLSConfigurations, TLSConfig{Mode: "automatic", Source: n.source})
					break
				}
			}
		}
		if len(s.Bindings) > 0 {
			sites = append(sites, s)
		}
	}
	return sites
}

func caddyJSONSites(l *loader, server Server, data []byte, source Source) []Site {
	root := structuredData(l, data, source)
	if root == nil {
		return nil
	}
	var sites []Site
	mapping(field(root, "apps", "http", "servers"), func(name string, n *yaml.Node) {
		for i, r := range sequence(field(n, "routes")) {
			s := newSite("caddy", server.ID, nodeSource(source.File, r))
			s.ID = stableID(server.ID, name, strconv.Itoa(i))
			for _, m := range sequence(field(r, "match")) {
				s.Names = append(s.Names, stringList(field(m, "host"))...)
			}
			for _, address := range stringList(field(n, "listen")) {
				addBinding(l, &s, address, field(n, "tls_connection_policies") != nil, s.Source)
			}
			var walk func(*yaml.Node)
			walk = func(node *yaml.Node) {
				if node == nil {
					return
				}
				if node.Kind == yaml.MappingNode {
					switch value(field(node, "handler")) {
					case "reverse_proxy":
						for _, up := range sequence(field(node, "upstreams")) {
							s.Routes = append(s.Routes, Route{Match: "/", Kind: "reverse_proxy", Target: safeTarget(value(field(up, "dial"))), Source: nodeSource(source.File, up)})
						}
					case "vars":
						s.DocumentRoot = value(field(node, "root"))
					}
					if field(node, "match", "host") != nil {
						l.issue("conditional_route", "warning", "Nested host matching needs Caddy's route evaluation.", s.Source)
					}
				}
				for _, c := range node.Content {
					walk(c)
				}
			}
			walk(r)
			sites = append(sites, s)
		}
	})
	return sites
}

func haproxySites(l *loader, server Server, data []byte, source Source) []Site {
	var sections []directive
	current := -1
	conditionalDepth := 0
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words, err := haproxyWords(line)
		if err != nil {
			l.issue("config_syntax", "error", "Invalid HAProxy quoted token.", Source{source.File, i + 1})
			continue
		}
		if len(words) == 0 {
			continue
		}
		d := directive{name: words[0], args: words[1:], source: Source{source.File, i + 1}}
		switch d.name {
		case ".if":
			conditionalDepth++
			l.issue("conditional_config", "warning", "HAProxy conditional preprocessing depends on build/runtime features; conditional directives are not asserted active.", d.source)
			continue
		case ".elif", ".else":
			continue
		case ".endif":
			if conditionalDepth > 0 {
				conditionalDepth--
			}
			continue
		}
		if conditionalDepth > 0 {
			continue
		}
		switch d.name {
		case "global", "defaults", "frontend", "backend", "listen", "peers", "resolvers", "userlist", "cache", "program":
			sections = append(sections, d)
			current = len(sections) - 1
		default:
			if current >= 0 {
				sections[current].children = append(sections[current].children, d)
			} else {
				l.issue("config_syntax", "error", "HAProxy directive outside a section.", d.source)
			}
		}
	}
	backends := map[string][]string{}
	var globals []directive
	for _, section := range sections {
		if section.name == "global" {
			globals = section.children
		}
		if section.name == "backend" || section.name == "listen" {
			for _, d := range section.children {
				if d.name == "server" && len(d.args) > 1 {
					backends[firstArg(section)] = append(backends[firstArg(section)], safeTarget(d.args[1]))
				}
				if d.name == "server-template" {
					l.issue("upstream_unresolved", "warning", "HAProxy server-template endpoints require runtime DNS/service discovery.", d.source)
				}
			}
		}
	}
	var sites []Site
	mode := "tcp"
	for _, section := range sections {
		if section.name == "defaults" {
			if m := lastValue(section.children, "mode"); m != "" {
				mode = m
			}
			continue
		}
		if section.name != "frontend" && section.name != "listen" {
			continue
		}
		s := newSite("haproxy", server.ID, section.source)
		s.ID = stableID(server.ID, section.name, firstArg(section))
		effective := lastValue(section.children, "mode")
		if effective == "" {
			effective = mode
		}
		if effective != "http" {
			s.Kind = "service"
		}
		for _, d := range section.children {
			switch d.name {
			case "bind":
				if len(d.args) > 0 {
					tls := false
					for _, a := range d.args[1:] {
						if a == "ssl" {
							tls = true
						}
					}
					for _, addr := range strings.Split(d.args[0], ",") {
						addBinding(l, &s, addr, tls, d.source)
					}
					if tls {
						t := TLSConfig{Mode: "terminate", Source: d.source, ProtocolPolicy: directValues(globals, "ssl-default-bind-options"), Ciphers: append(directValues(globals, "ssl-default-bind-ciphers"), directValues(globals, "ssl-default-bind-ciphersuites")...)}
						for i := 1; i < len(d.args); i++ {
							key := d.args[i]
							if i+1 >= len(d.args) {
								break
							}
							v := d.args[i+1]
							switch key {
							case "crt":
								t.Certificates = append(t.Certificates, certificateRef(v, ""))
							case "ca-file":
								t.CAFiles = append(t.CAFiles, v)
							case "verify":
								t.ClientAuth = v
							case "ssl-min-ver":
								t.MinVersion = v
							case "ssl-max-ver":
								t.MaxVersion = v
							case "alpn":
								t.ALPN = strings.Split(v, ",")
							case "ciphers", "ciphersuites":
								t.Ciphers = append(t.Ciphers, v)
							}
						}
						s.TLSConfigurations = append(s.TLSConfigurations, t)
					}
				}
			case "default_backend", "use_backend":
				if len(d.args) > 0 {
					match := "/"
					if len(d.args) > 1 {
						match = "conditional_backend"
					}
					s.Routes = append(s.Routes, Route{Match: match, Kind: "reverse_proxy", Target: safeTarget(d.args[0]), Endpoints: backends[d.args[0]], Source: d.source})
				}
			case "acl":
				if len(d.args) > 2 && (d.args[1] == "hdr(host)" || d.args[1] == "hdr_dom(host)") {
					literal := true
					for _, a := range d.args[2:] {
						if a == "-f" || a == "-m" {
							literal = false
						}
					}
					if !literal {
						l.issue("dynamic_host", "warning", "HAProxy host pattern files or explicit match methods are not expanded.", d.source)
						continue
					}
					for _, v := range d.args[2:] {
						if strings.HasPrefix(v, "#") {
							break
						}
						if !strings.HasPrefix(v, "-") {
							s.Names = appendUnique(s.Names, v)
						}
					}
				}
			case "http-request", "http-response", "use-server":
				l.issue("conditional_route", "warning", "HAProxy request/response rules are not executed; endpoints are configuration candidates.", d.source)
			}
		}
		if section.name == "listen" {
			for _, target := range backends[firstArg(section)] {
				s.Routes = append(s.Routes, Route{Match: "/", Kind: "reverse_proxy", Target: target, Source: section.source})
			}
		}
		if len(s.Bindings) > 0 {
			sites = append(sites, s)
		}
	}
	return sites
}
