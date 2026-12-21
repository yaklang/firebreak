package discovery

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"github.com/pelletier/go-toml/v2"
	"io"
	"net"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Work on syntax nodes rather than decoding to interface maps: retain source
// lines and reject aliases (including cycles) and excessive nesting up front.
func structuredData(l *loader, data []byte, source Source) *yaml.Node {
	if strings.HasSuffix(strings.ToLower(source.File), ".toml") {
		if err := l.tomlBudget(data); err != nil {
			l.issue("config_structure", "error", err.Error(), source)
			return nil
		}
		var doc map[string]any
		if err := toml.Unmarshal(data, &doc); err != nil {
			l.issue("config_syntax", "error", "Invalid TOML configuration.", source)
			return nil
		}
		var root yaml.Node
		if !boundedTOMLTree(doc, 0, l.options.MaxDepth) {
			l.issue("config_structure", "error", "TOML nesting limit exceeded.", source)
			return nil
		}
		if err := root.Encode(doc); err != nil {
			l.issue("config_structure", "error", "Cannot represent TOML configuration.", source)
			return nil
		}
		return &root
	}
	if strings.HasSuffix(strings.ToLower(source.File), ".json") {
		return jsonData(l, data, source)
	}
	var root yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&root); err != nil {
		l.issue("config_syntax", "error", "Invalid JSON/YAML configuration.", source)
		return nil
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		l.issue("config_documents", "warning", "Multiple YAML documents are not an effective single-server configuration.", source)
		return nil
	}
	nodeCount := 0
	var check func(*yaml.Node, int) bool
	check = func(n *yaml.Node, depth int) bool {
		nodeCount++
		if nodeCount > 200000 || l.ctx.Err() != nil {
			return false
		}
		if depth > l.options.MaxDepth || n.Kind == yaml.AliasNode {
			return false
		}
		keys := map[string]bool{}
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 {
				if keys[c.Value] || c.Value == "<<" {
					return false
				}
				keys[c.Value] = true
			}
			if !check(c, depth+1) {
				return false
			}
		}
		return true
	}
	if !check(&root, 0) {
		l.issue("config_structure", "error", "Aliases, duplicate keys, merge keys or excessive nesting require explicit configuration expansion.", source)
		return nil
	}
	if len(root.Content) == 0 {
		return nil
	}
	if root.Content[0].Kind != yaml.MappingNode {
		l.issue("config_structure", "error", "Expected a JSON/YAML configuration object.", source)
		return nil
	}
	return root.Content[0]
}

func field(n *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		var next *yaml.Node
		if n != nil && n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == key {
					next = n.Content[i+1]
					break
				}
			}
		}
		n = next
	}
	return n
}
func value(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}
func sequence(n *yaml.Node) []*yaml.Node {
	if n != nil && n.Kind == yaml.SequenceNode {
		return n.Content
	}
	return nil
}
func mapping(n *yaml.Node, fn func(string, *yaml.Node)) {
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			fn(n.Content[i].Value, n.Content[i+1])
		}
	}
}
func stringList(n *yaml.Node) []string {
	out := []string{}
	for _, v := range sequence(n) {
		out = append(out, v.Value)
	}
	return out
}
func nodeSource(file string, n *yaml.Node) Source {
	line := 1
	if n != nil && n.Line > 0 {
		line = n.Line
	}
	return Source{file, line}
}

func addBinding(l *loader, s *Site, address string, tls bool, source Source) {
	if strings.ContainsAny(address, "${}%") {
		l.issue("dynamic_binding", "warning", "Unresolved listener expression.", source)
		return
	}
	b, err := parseBinding(address, source, 0)
	if err != nil {
		l.issue("binding_invalid", "warning", "Listener address could not be resolved to a concrete port.", source)
		return
	}
	b.TLS = tls
	if s.Engine == "caddy" || s.Engine == "traefik" {
		b.AnyAddressFamily = genericWildcard(address)
	}
	s.Bindings = append(s.Bindings, b)
}

func extendedSites(l *loader, server Server, name string) []Site {
	data, real, err := l.read(name, 0)
	source := Source{l.display(name), 1}
	if err != nil {
		l.issue("config_read", "error", err.Error(), source)
		return nil
	}
	defer delete(l.stack, real)
	switch server.Engine {
	case "caddy":
		if strings.HasSuffix(strings.ToLower(name), ".json") {
			return caddyJSONSites(l, server, data, source)
		}
		return caddySites(l, server, data, source)
	case "haproxy":
		return haproxySites(l, server, data, source)
	case "traefik":
		return traefikSites(l, server, data, source)
	case "envoy":
		return envoySites(l, server, data, source)
	case "iis", "tomcat":
		return xmlSites(l, server, data, source)
	default:
		l.issue("config_candidate", "warning", "Recognized configuration file; this engine currently supports runtime identification, not site extraction.", source)
		return nil
	}
}

func traefikSites(l *loader, server Server, data []byte, source Source) []Site {
	root := structuredData(l, data, source)
	if root == nil {
		return nil
	}
	var sites []Site
	entrypoints := field(root, "entryPoints")
	if field(root, "providers") != nil {
		l.issue("dynamic_provider", "warning", "Provider discovery is not queried; Docker/Kubernetes/file-provider routes may be missing. Supply a dynamic configuration snapshot separately.", source)
	}
	mapping(field(root, "http", "routers"), func(key string, n *yaml.Node) {
		s := newSite("traefik", server.ID, nodeSource(source.File, n))
		s.ID = stableID(server.ID, "router", key)
		rule := value(field(n, "rule"))
		hosts, dynamic, ruleErr := parseTraefikRule(rule)
		s.Names = hosts
		if tls := traefikTLS(l, root, n, s.Source); tls != nil {
			s.TLSConfigurations = append(s.TLSConfigurations, *tls)
		}
		if ruleErr != nil {
			l.issue("rule_syntax", "warning", ruleErr.Error(), s.Source)
		}
		if dynamic {
			l.issue("dynamic_host", "warning", "HostRegexp is not a finite list of website names.", s.Source)
		}
		entries := stringList(field(n, "entryPoints"))
		if len(entries) == 0 {
			mapping(entrypoints, func(k string, _ *yaml.Node) { entries = append(entries, k) })
		}
		for _, ep := range entries {
			address := value(field(entrypoints, ep, "address"))
			if address != "" {
				addBinding(l, &s, strings.TrimSuffix(address, "/tcp"), field(n, "tls") != nil, s.Source)
			} else {
				l.issue("entrypoint_unresolved", "warning", "Router references an entrypoint not present in this snapshot.", s.Source)
			}
		}
		if len(entries) == 0 {
			l.issue("entrypoint_unresolved", "warning", "Router listener depends on the separate static configuration.", s.Source)
		}
		backend := value(field(n, "service"))
		// Rules may contain Authorization/header values; never copy raw rules.
		route := Route{Match: "router:" + key, Kind: "reverse_proxy", Target: backend, Source: s.Source}
		route.TLS = traefikUpstreamTLS(root, backend, s.Source)
		for _, up := range sequence(field(root, "http", "services", backend, "loadBalancer", "servers")) {
			if u := value(field(up, "url")); u != "" {
				route.Endpoints = append(route.Endpoints, safeTarget(u))
			}
		}
		if backend != "" {
			s.Routes = append(s.Routes, route)
			if len(route.Endpoints) == 0 {
				l.issue("upstream_unresolved", "warning", "Router service endpoints are dynamic or absent from this snapshot.", s.Source)
			}
		}
		sites = append(sites, s)
	})
	return sites
}

func envoySites(l *loader, server Server, data []byte, source Source) []Site {
	root := structuredData(l, data, source)
	if root == nil {
		return nil
	}
	var sites []Site
	if field(root, "dynamic_resources") != nil {
		l.issue("dynamic_provider", "warning", "Envoy xDS resources are not present in the static bootstrap snapshot.", source)
	}
	clusters := map[string][]string{}
	clusterTLS := map[string]*TLSConfig{}
	for _, c := range sequence(field(root, "static_resources", "clusters")) {
		key := value(field(c, "name"))
		clusterTLS[key] = envoyTLS(field(c, "transport_socket"), nodeSource(source.File, c), "originate")
		for _, ep := range sequence(field(c, "load_assignment", "endpoints")) {
			for _, lb := range sequence(field(ep, "lb_endpoints")) {
				a := field(lb, "endpoint", "address", "socket_address")
				if a != nil {
					clusters[key] = append(clusters[key], net.JoinHostPort(value(field(a, "address")), value(field(a, "port_value"))))
				}
			}
		}
	}
	for li, listener := range sequence(field(root, "static_resources", "listeners")) {
		a := field(listener, "address", "socket_address")
		address := net.JoinHostPort(value(field(a, "address")), value(field(a, "port_value")))
		for ci, chain := range sequence(field(listener, "filter_chains")) {
			for _, filter := range sequence(field(chain, "filters")) {
				if value(field(filter, "name")) != "envoy.filters.network.http_connection_manager" {
					l.issue("non_http_config", "info", "Non-HTTP Envoy filter is not a website.", nodeSource(source.File, filter))
					continue
				}
				h := field(filter, "typed_config")
				if field(h, "rds") != nil {
					l.issue("dynamic_provider", "warning", "Envoy routes are obtained through RDS.", nodeSource(source.File, h))
				}
				for vi, vh := range sequence(field(h, "route_config", "virtual_hosts")) {
					s := newSite("envoy", server.ID, nodeSource(source.File, vh))
					s.ID = stableID(server.ID, fmt.Sprint(li, ":", ci, ":", vi))
					s.Names = stringList(field(vh, "domains"))
					if tls := envoyTLS(field(chain, "transport_socket"), nodeSource(source.File, chain), "terminate"); tls != nil {
						s.TLSConfigurations = append(s.TLSConfigurations, *tls)
					}
					for _, name := range stringList(field(chain, "filter_chain_match", "server_names")) {
						s.Domains = append(s.Domains, DomainPattern{Pattern: name, Kind: "sni", Source: nodeSource(source.File, chain)})
					}
					addBinding(l, &s, address, value(field(chain, "transport_socket", "name")) == "envoy.transport_sockets.tls", s.Source)
					for _, r := range sequence(field(vh, "routes")) {
						match := value(field(r, "match", "prefix"))
						if match == "" {
							match = value(field(r, "match", "path"))
						}
						target := value(field(r, "route", "cluster"))
						if target != "" {
							s.Routes = append(s.Routes, Route{Match: match, Kind: "reverse_proxy", Target: target, Endpoints: clusters[target], TLS: clusterTLS[target], Source: nodeSource(source.File, r)})
							if len(clusters[target]) == 0 {
								l.issue("upstream_unresolved", "warning", "Envoy cluster endpoints are absent or dynamic.", s.Source)
							}
						} else {
							l.issue("route_unresolved", "warning", "Weighted, dynamic or redirect route needs further interpretation.", nodeSource(source.File, r))
						}
					}
					sites = append(sites, s)
				}
			}
		}
	}
	return sites
}

type xmlElement struct {
	name     string
	attrs    map[string]string
	children []*xmlElement
	text     string
	line     int
}

func (n *xmlElement) childrenNamed(name string) []*xmlElement {
	var out []*xmlElement
	for _, c := range n.children {
		if c.name == name {
			out = append(out, c)
		}
	}
	return out
}
func (n *xmlElement) child(name string) *xmlElement {
	for _, c := range n.children {
		if c.name == name {
			return c
		}
	}
	return &xmlElement{attrs: map[string]string{}}
}

func readXML(l *loader, data []byte, source Source) *xmlElement {
	d := xml.NewDecoder(bytes.NewReader(data))
	root := &xmlElement{attrs: map[string]string{}}
	stack := []*xmlElement{root}
	for {
		line, _ := d.InputPos()
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			l.issue("config_syntax", "error", "Invalid XML configuration.", source)
			return nil
		}
		switch v := t.(type) {
		case xml.StartElement:
			if len(stack) == 1 && len(root.children) != 0 {
				l.issue("config_structure", "error", "XML configuration must have one document element.", Source{source.File, line})
				return nil
			}
			if len(stack) > l.options.MaxDepth {
				l.issue("config_structure", "error", "XML nesting limit exceeded.", source)
				return nil
			}
			n := &xmlElement{name: v.Name.Local, attrs: map[string]string{}, line: line}
			attributes := map[xml.Name]bool{}
			for _, a := range v.Attr {
				if attributes[a.Name] {
					l.issue("config_structure", "error", "Duplicate XML attribute.", Source{source.File, line})
					return nil
				}
				attributes[a.Name] = true
				// A namespaced attribute must not overwrite an unqualified field.
				if a.Name.Space == "" {
					n.attrs[a.Name.Local] = a.Value
				}
			}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 1 && strings.TrimSpace(string(v)) != "" {
				l.issue("config_syntax", "error", "Text outside the XML document element.", Source{source.File, line})
				return nil
			}
			stack[len(stack)-1].text += string(v)
		case xml.Directive:
			l.issue("xml_directive", "warning", "XML directives and external entities are not evaluated.", source)
		}
	}
	if len(root.children) != 1 {
		l.issue("config_structure", "error", "Expected one XML document element.", source)
		return nil
	}
	return root
}

func xmlSites(l *loader, server Server, data []byte, source Source) []Site {
	root := readXML(l, data, source)
	if root == nil {
		return nil
	}
	var sites []Site
	if server.Engine == "iis" {
		for i, n := range root.child("configuration").child("system.applicationHost").child("sites").childrenNamed("site") {
			s := newSite("iis", server.ID, Source{source.File, n.line})
			s.ID = stableID(server.ID, "site", strconv.Itoa(i))
			for _, b := range n.child("bindings").childrenNamed("binding") {
				protocol := b.attrs["protocol"]
				if protocol != "http" && protocol != "https" {
					continue
				}
				raw := b.attrs["bindingInformation"]
				end := strings.LastIndex(raw, ":")
				if end < 0 {
					l.issue("binding_invalid", "warning", "IIS bindingInformation is incomplete.", s.Source)
					continue
				}
				host := raw[end+1:]
				if host != "" {
					s.Names = appendUnique(s.Names, host)
				}
				addBinding(l, &s, raw[:end], protocol == "https", s.Source)
			}
			for _, app := range n.childrenNamed("application") {
				for _, v := range app.childrenNamed("virtualDirectory") {
					path := strings.TrimRight(app.attrs["path"], "/") + v.attrs["path"]
					if path == "/" {
						s.DocumentRoot = v.attrs["physicalPath"]
					}
					s.Routes = append(s.Routes, Route{Match: path, Kind: "static", Target: v.attrs["physicalPath"], Source: Source{source.File, v.line}})
				}
			}
			if len(s.Bindings) > 0 {
				sites = append(sites, s)
			}
		}
	} else {
		for si, service := range root.child("Server").childrenNamed("Service") {
			for hi, host := range service.child("Engine").childrenNamed("Host") {
				s := newSite("tomcat", server.ID, Source{source.File, host.line})
				s.ID = stableID(server.ID, fmt.Sprint(si, ":", hi))
				s.Names = append(s.Names, host.attrs["name"])
				for _, a := range host.childrenNamed("Alias") {
					s.Names = appendUnique(s.Names, strings.TrimSpace(a.text))
				}
				for _, c := range service.childrenNamed("Connector") {
					protocol := c.attrs["protocol"]
					if strings.Contains(strings.ToLower(protocol), "ajp") {
						continue
					}
					addr := c.attrs["address"]
					if addr == "" {
						addr = "0.0.0.0"
					}
					addBinding(l, &s, net.JoinHostPort(addr, c.attrs["port"]), strings.EqualFold(c.attrs["SSLEnabled"], "true"), Source{source.File, c.line})
				}
				for _, c := range host.childrenNamed("Context") {
					s.Routes = append(s.Routes, Route{Match: c.attrs["path"], Kind: "application", Target: c.attrs["docBase"], Source: Source{source.File, c.line}})
				}
				if host.attrs["appBase"] != "" {
					l.issue("deployment_directory", "warning", "Tomcat appBase may contain separately deployed applications; server.xml alone is not the effective deployment inventory.", s.Source)
				}
				if len(s.Bindings) > 0 {
					sites = append(sites, s)
				}
			}
		}
	}
	return sites
}
