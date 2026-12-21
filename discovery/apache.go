package discovery

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

type apacheContext struct {
	root    string
	defines map[string]string
}

// Expand only the Apache ${name} token form, once, from the explicit Define
// scope. Values are not re-tokenized or recursively expanded, and the host's
// environment is never substituted into a configuration snapshot.
func apacheVariables(input string, defines map[string]string) string {
	result, err := boundedApacheVariables(input, defines, 65536)
	if err != nil {
		return input
	}
	return result
}
func boundedApacheVariables(input string, defines map[string]string, limit int) (string, error) {
	var out strings.Builder
	for i := 0; i < len(input); {
		if input[i] == '$' && i+1 < len(input) && input[i+1] == '{' {
			end := i + 2
			for end < len(input) && input[end] != '}' {
				end++
			}
			if end < len(input) {
				name := input[i+2 : end]
				if v, ok := defines[name]; ok && name != "" {
					if out.Len()+len(v) > limit {
						return "", errors.New("Apache variable expansion limit exceeded")
					}
					out.WriteString(v)
				} else {
					out.WriteString(input[i : end+1])
				}
				i = end + 1
				continue
			}
		}
		out.WriteByte(input[i])
		if out.Len() > limit {
			return "", errors.New("Apache variable expansion limit exceeded")
		}
		i++
	}
	return out.String(), nil
}

func (l *loader) apacheFile(name string, env *apacheContext, depth int) []directive {
	data, real, err := l.read(name, depth)
	if err != nil {
		l.issue("config_read", "error", err.Error(), Source{l.display(name), 1})
		return nil
	}
	defer delete(l.stack, real)
	nodes, err := parseApache(string(data), l.display(name), l.options.MaxDepth)
	if err != nil {
		l.issue("config_syntax", "error", err.Error(), Source{l.display(name), 1})
		return nil
	}
	return l.expandApache(nodes, env, depth)
}

func (l *loader) expandApache(nodes []directive, env *apacheContext, depth int) []directive {
	var result []directive
	for _, n := range nodes {
		if l.ctx.Err() != nil {
			l.issue("config_cancelled", "warning", "Configuration expansion cancelled.", n.source)
			break
		}
		valid := true
		for i, arg := range n.args {
			if !strings.Contains(arg, "${") {
				continue
			}
			value, err := boundedApacheVariables(arg, env.defines, 65536)
			if err != nil || len(value)+l.options.budget.expandedBytes > 16<<20 {
				l.issue("variable_expansion_limit", "error", "Apache variable expansion budget exceeded.", n.source)
				valid = false
				break
			}
			l.options.budget.expandedBytes += len(value)
			n.args[i] = value
		}
		if !valid {
			continue
		}
		switch n.name {
		case "define":
			if len(n.args) > 0 {
				value := "1"
				if len(n.args) > 1 {
					value = n.args[1]
				}
				env.defines[n.args[0]] = value
			}
		case "undefine":
			delete(env.defines, firstArg(n))
		case "serverroot":
			root, err := l.resolve(firstArg(n), env.root)
			if err != nil {
				l.issue("server_root", "error", err.Error(), n.source)
			} else {
				env.root = root
			}
		case "include", "includeoptional":
			if len(n.args) != 1 {
				l.issue("directive_arguments", "error", "Include needs one path.", n.source)
				continue
			}
			for _, name := range l.includes(n.args[0], env.root, n.name == "includeoptional", true, n.source) {
				result = append(result, l.apacheFile(name, env, depth+1)...)
			}
			continue
		case "ifdefine":
			arg := firstArg(n)
			_, defined := env.defines[strings.TrimPrefix(arg, "!")]
			if defined {
				if !strings.HasPrefix(arg, "!") {
					result = append(result, l.expandApache(n.children, env, depth)...)
				}
				continue
			}
		}
		// Unknown condition branches are parsed with isolated Define/ServerRoot
		// state; their values must not leak into unconditional configuration.
		childEnv := env
		if conditionalApache(n.name) {
			copy := *env
			copy.defines = map[string]string{}
			for k, v := range env.defines {
				copy.defines[k] = v
			}
			childEnv = &copy
		}
		n.children = l.expandApache(n.children, childEnv, depth)
		for _, arg := range n.args {
			if strings.Contains(arg, "${") {
				l.issue("unresolved_variable", "warning", "Apache variable is unresolved; server startup environment is not assumed.", n.source)
				break
			}
		}
		result = append(result, n)
	}
	return result
}

func conditionalApache(name string) bool {
	switch name {
	case "if", "ifmodule", "ifdefine", "ifversion", "iffile", "ifdirective", "ifsection", "else", "elseif":
		return true
	}
	return false
}

func apacheSites(l *loader, serverID string, nodes []directive) []Site {
	var sites []Site
	var globals []directive
	// Conditional directives must not silently become unconditional defaults.
	for _, n := range nodes {
		if n.name != "virtualhost" && !conditionalApache(n.name) {
			globals = append(globals, n)
		}
	}
	groups := map[string][]string{}
	var collectGroups func([]directive)
	collectGroups = func(ds []directive) {
		for _, n := range ds {
			if n.name == "proxy" && strings.HasPrefix(firstArg(n), "balancer://") {
				for _, d := range n.children {
					if d.name == "balancermember" {
						groups[firstArg(n)] = append(groups[firstArg(n)], safeTarget(firstArg(d)))
					}
				}
			}
			collectGroups(n.children)
		}
	}
	collectGroups(nodes)
	var walk func([]directive, []string)
	walk = func(ds []directive, conditions []string) {
		for _, n := range ds {
			if conditionalApache(n.name) {
				l.issue("conditional_config", "warning", "Apache conditional section is not proven active: "+n.name, n.source)
				walk(n.children, append(append([]string{}, conditions...), n.name))
				continue
			}
			if n.name != "virtualhost" {
				continue
			}
			s := apacheSite(l, serverID, n, globals, groups)
			s.Conditions = append(s.Conditions, conditions...)
			sites = append(sites, s)
		}
	}
	walk(nodes, nil)
	// A main server is also a website even without a VirtualHost declaration.
	if len(sites) == 0 && (lastValue(globals, "servername") != "" || lastValue(globals, "documentroot") != "") {
		n := directive{name: "virtualhost", source: Source{}, children: globals}
		for _, d := range globals {
			if n.source.File == "" {
				n.source = d.source
			}
			if d.name == "listen" {
				n.args = append(n.args, firstArg(d))
			}
		}
		sites = append(sites, apacheSite(l, serverID, n, nil, groups))
	}
	return sites
}

func apacheSite(l *loader, serverID string, n directive, globals []directive, groups map[string][]string) Site {
	s := newSite("apache", serverID, n.source)
	name := inheritedValue(n.children, globals, "servername")
	if name != "" {
		if !strings.Contains(name, "://") {
			name = "http://" + name
		}
		if parsed, err := url.Parse(name); err == nil && parsed.Hostname() != "" {
			name = parsed.Hostname()
		} else {
			name = strings.TrimPrefix(name, "http://")
		}
		s.Names = append(s.Names, name)
	}
	s.Names = append(s.Names, directValues(n.children, "serveralias")...)
	s.DocumentRoot = inheritedValue(n.children, globals, "documentroot")
	s.CertificateFiles = inheritedValues(n.children, globals, "sslcertificatefile")
	s.CertificateKeyFiles = inheritedValues(n.children, globals, "sslcertificatekeyfile")
	secure := strings.EqualFold(inheritedValue(n.children, globals, "sslengine"), "on")
	if secure {
		s.TLSConfigurations = append(s.TLSConfigurations, apacheTLS(n.children, globals, n.source, false))
	}
	s.HTTPSettings = configSettings(n.children, globals, "protocols", "proxypreservehost", "proxytimeout", "sslstrictsnivhostcheck", "sslhonorcipherorder", "limitrequestbody")
	for _, arg := range n.args {
		b, err := parseBinding(arg, n.source, 80)
		if err != nil {
			l.issue("listen_invalid", "error", err.Error(), n.source)
			continue
		}
		b.TLS = secure
		b.AnyAddressFamily = genericWildcard(arg)
		s.Bindings = append(s.Bindings, b)
	}
	if len(s.Bindings) == 0 {
		l.issue("listen_missing", "warning", "No usable VirtualHost/Listen address found.", n.source)
	}
	var routes func([]directive, string)
	routes = func(ds []directive, location string) {
		for _, d := range ds {
			switch d.name {
			case "location", "locationmatch":
				routes(d.children, firstArg(d))
			case "proxypass", "proxypassmatch":
				path, target := location, ""
				if location != "" {
					target = firstArg(d)
				} else if len(d.args) >= 2 {
					path, target = d.args[0], d.args[1]
				}
				if target == "" {
					l.issue("directive_arguments", "error", "ProxyPass needs a target.", d.source)
					continue
				}
				r := Route{Match: path, Kind: d.name, Target: safeTarget(target), Source: d.source}
				if strings.HasPrefix(target, "https://") {
					t := apacheTLS(n.children, globals, d.source, true)
					r.TLS = &t
				}
				for group, endpoints := range groups {
					if r.Target == group || strings.HasPrefix(r.Target, strings.TrimSuffix(group, "/")+"/") {
						r.Endpoints = endpoints
					}
				}
				s.Routes = append(s.Routes, r)
			case "sethandler":
				if strings.HasPrefix(firstArg(d), "proxy:") {
					s.Routes = append(s.Routes, Route{Match: location, Kind: "handler", Target: safeTarget(strings.TrimPrefix(firstArg(d), "proxy:")), Source: d.source})
				}
			case "redirect", "redirectmatch":
				if len(d.args) >= 2 {
					s.Routes = append(s.Routes, Route{Match: d.args[len(d.args)-2], Kind: "redirect", Target: safeTarget(d.args[len(d.args)-1]), Source: d.source})
				}
			case "rewriterule":
				l.issue("rewrite_not_evaluated", "warning", "RewriteRule may change routing; discovery does not execute rewrite expressions.", d.source)
			default:
				if conditionalApache(d.name) {
					s.Conditions = appendUnique(s.Conditions, d.name)
					l.issue("conditional_route", "warning", "Conditional Apache route is not proven active.", d.source)
				}
				routes(d.children, location)
			}
		}
	}
	// Apache merges per-server proxy routes. Keep the origin of every directive.
	routes(globals, "")
	routes(n.children, "")
	if s.DocumentRoot != "" && !filepath.IsAbs(s.DocumentRoot) && !strings.HasPrefix(s.DocumentRoot, "/") {
		l.issue("relative_document_root", "info", "DocumentRoot is relative to the server's configured ServerRoot.", n.source)
	}
	return s
}
