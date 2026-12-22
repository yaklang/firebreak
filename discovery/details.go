package discovery

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// These are configuration observations, never proof of a successful TLS
// handshake, DNS resolution, certificate validity or loaded configuration.
type DomainPattern struct {
	Pattern string `json:"pattern"`
	Kind    string `json:"kind"` // exact, wildcard, regex, catch_all, dynamic
	Source  Source `json:"source"`
}
type ConfigSetting struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
	Source Source   `json:"source"`
}
type CertificateReference struct {
	Certificate       string `json:"certificate,omitempty"`
	Key               string `json:"key,omitempty"`
	InlineCertificate bool   `json:"inlineCertificate,omitempty"`
	InlineKey         bool   `json:"inlineKey,omitempty"`
}
type TLSConfig struct {
	Mode           string                 `json:"mode"`
	ProtocolPolicy []string               `json:"protocolPolicy,omitempty"`
	MinVersion     string                 `json:"minVersion,omitempty"`
	MaxVersion     string                 `json:"maxVersion,omitempty"`
	Ciphers        []string               `json:"ciphers,omitempty"`
	ALPN           []string               `json:"alpn,omitempty"`
	ClientAuth     string                 `json:"clientAuth,omitempty"`
	CAFiles        []string               `json:"caFiles,omitempty"`
	InlineTrust    bool                   `json:"inlineTrust,omitempty"`
	Certificates   []CertificateReference `json:"certificates,omitempty"`
	ServerName     string                 `json:"serverName,omitempty"`
	SendSNI        *bool                  `json:"sendSNI,omitempty"`
	VerifyPeer     *bool                  `json:"verifyPeer,omitempty"`
	Resolver       string                 `json:"resolver,omitempty"`
	Options        string                 `json:"options,omitempty"`
	Source         Source                 `json:"source"`
}
type Origin struct {
	Address    string `json:"address"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Socket     string `json:"socket,omitempty"`
	Resolution string `json:"resolution"` // literal, dns_required, dynamic, reference
	Source     Source `json:"source"`
}

func boolSetting(v string) *bool {
	if v == "" {
		return nil
	}
	b := v == "on" || v == "true" || v == "required"
	return &b
}
func certificateRef(cert, key string) CertificateReference {
	c := CertificateReference{}
	if inlineMaterial(cert) {
		c.InlineCertificate = true
	} else {
		c.Certificate = cert
	}
	if inlineMaterial(key) {
		c.InlineKey = true
	} else {
		c.Key = key
	}
	return c
}

func inlineMaterial(v string) bool {
	return strings.Contains(v, "-----BEGIN") || strings.ContainsAny(v, "\r\n") || strings.HasPrefix(v, "data:")
}
func referenceFiles(files []string) []string {
	out := files[:0]
	for _, f := range files {
		if !inlineMaterial(f) {
			out = append(out, f)
		}
	}
	return out
}
func sanitizeTLS(t *TLSConfig) {
	for _, v := range t.CAFiles {
		if inlineMaterial(v) {
			t.InlineTrust = true
		}
	}
	t.CAFiles = referenceFiles(t.CAFiles)
}
func configSettings(local, parent []directive, keys ...string) []ConfigSetting {
	var out []ConfigSetting
	for _, key := range keys {
		ds := parent
		for _, d := range local {
			if d.name == key {
				ds = local
				break
			}
		}
		for _, d := range ds {
			if d.name == key {
				out = append(out, ConfigSetting{key, append([]string{}, d.args...), d.source})
			}
		}
	}
	return out
}
func nginxTLS(local, parent []directive, source Source, prefix string) *TLSConfig {
	get := func(k string) string { return inheritedValue(local, parent, prefix+k) }
	values := func(k string) []string { return inheritedValues(local, parent, prefix+k) }
	t := &TLSConfig{Mode: "terminate", Source: source, ProtocolPolicy: values("protocols"), Ciphers: values("ciphers"), ClientAuth: get("verify_client"), CAFiles: values("trusted_certificate")}
	t.CAFiles = append(t.CAFiles, values("client_certificate")...)
	certs, keys := values("certificate"), values("certificate_key")
	for i, c := range certs {
		key := ""
		if i < len(keys) {
			key = keys[i]
		}
		t.Certificates = append(t.Certificates, certificateRef(c, key))
	}
	if prefix != "ssl_" {
		t.Mode = "originate"
		t.ServerName = get("name")
		t.SendSNI = boolSetting(get("server_name"))
		t.VerifyPeer = boolSetting(get("verify"))
	}
	return t
}

func apacheTLS(local, parent []directive, source Source, proxy bool) TLSConfig {
	prefix := "ssl"
	mode := "terminate"
	if proxy {
		prefix = "sslproxy"
		mode = "originate"
	}
	get := func(k string) string { return inheritedValue(local, parent, prefix+k) }
	values := func(k string) []string { return inheritedValues(local, parent, prefix+k) }
	t := TLSConfig{Mode: mode, Source: source, ProtocolPolicy: values("protocol"), Ciphers: values("ciphersuite"), CAFiles: values("cacertificatefile")}
	if proxy {
		if get("verify") != "" {
			b := get("verify") == "require"
			t.VerifyPeer = &b
		}
	} else {
		t.ClientAuth = get("verifyclient")
		certs, keys := values("certificatefile"), values("certificatekeyfile")
		for i, c := range certs {
			k := ""
			if i < len(keys) {
				k = keys[i]
			}
			t.Certificates = append(t.Certificates, certificateRef(c, k))
		}
	}
	return t
}

// Array directives inherit only from the nearest defining scope.
func overlayDirectives(parent, local []directive) []directive {
	keys := map[string]bool{}
	for _, d := range local {
		keys[d.name] = true
	}
	out := make([]directive, 0, len(parent)+len(local))
	for _, d := range parent {
		if !keys[d.name] {
			out = append(out, d)
		}
	}
	return append(out, local...)
}

func upstreamTLSDirectives(nodes []directive) []directive {
	var out []directive
	for _, n := range nodes {
		if strings.HasPrefix(n.name, "proxy_ssl_") || strings.HasPrefix(n.name, "grpc_ssl_") {
			out = append(out, n)
		}
	}
	return out
}
func completeSiteDetails(l *loader, s *Site) {
	s.CertificateFiles = referenceFiles(s.CertificateFiles)
	s.CertificateKeyFiles = referenceFiles(s.CertificateKeyFiles)
	for i := range s.TLSConfigurations {
		sanitizeTLS(&s.TLSConfigurations[i])
	}
	for _, name := range s.Names {
		kind := "exact"
		switch {
		case name == "_" || name == "*" || name == "":
			kind = "catch_all"
		case strings.HasPrefix(name, "~"):
			kind = "regex"
		case strings.ContainsAny(name, "${}%"):
			kind = "dynamic"
		case strings.Contains(name, "*") || strings.HasPrefix(name, "."):
			kind = "wildcard"
		}
		s.Domains = append(s.Domains, DomainPattern{name, kind, s.Source})
	}
	for i := range s.Routes {
		r := &s.Routes[i]
		if r.TLS != nil {
			sanitizeTLS(r.TLS)
		}
		switch r.Kind {
		case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "reverse_proxy", "php_fastcgi", "proxypass", "proxypassmatch", "handler":
		default:
			continue
		}
		endpoints := r.Endpoints
		if len(endpoints) == 0 {
			endpoints = []string{r.Target}
		}
		for _, ep := range endpoints {
			if ep != "" {
				if l.options.budget.references >= 20000 {
					l.issue("origin_limit", "warning", "Origin reference limit (20000) reached; output is incomplete.", r.Source)
					break
				}
				l.options.budget.references++
				r.Origins = append(r.Origins, parseOrigin(ep, r.Target, r.Kind, r.Source))
			}
		}
	}
}

func (l *loader) limitSites(sites []Site) []Site {
	b := l.options.budget
	if remaining := max(0, 5000-b.sites); len(sites) > remaining {
		sites = sites[:remaining]
		l.issue("site_limit", "warning", "Site limit (5000) reached; output is incomplete.", Source{})
	}
	b.sites += len(sites)
	for i := range sites {
		s := &sites[i]
		if remaining := max(0, 20000-b.routes); len(s.Routes) > remaining {
			s.Routes = s.Routes[:remaining]
			l.issue("route_limit", "warning", "Route limit (20000) reached; output is incomplete.", s.Source)
		}
		b.routes += len(s.Routes)
		// Endpoint slices can be shared by thousands of routes. Cap their expanded
		// JSON representation too, not just their initial in-memory allocation.
		for j := range s.Routes {
			r := &s.Routes[j]
			remaining := max(0, 20000-b.endpoints)
			if len(r.Endpoints) > remaining {
				r.Endpoints = r.Endpoints[:remaining]
				l.issue("origin_limit", "warning", "Origin reference limit (20000) reached; output is incomplete.", r.Source)
			}
			b.endpoints += len(r.Endpoints)
		}
	}
	return sites
}
func parseOrigin(raw, target, kind string, source Source) Origin {
	o := Origin{Address: safeTarget(raw), Resolution: "dns_required", Source: source}
	if strings.ContainsAny(raw, "${}%") {
		o.Resolution = "dynamic"
		return o
	}
	if strings.HasPrefix(raw, "unix:") {
		o.Socket = strings.TrimPrefix(strings.Split(raw, "|")[0], "unix:")
		o.Resolution = "literal"
		return o
	}
	if strings.HasPrefix(raw, "unix//") {
		o.Socket = strings.TrimPrefix(raw, "unix/")
		o.Resolution = "literal"
		return o
	}
	if scheme, rest, ok := strings.Cut(raw, "://unix:"); ok {
		o.Scheme = scheme
		o.Socket = rest
		if i := strings.Index(rest, ":/"); i >= 0 {
			o.Socket = rest[:i]
		}
		o.Resolution = "literal"
		return o
	}
	address := raw
	if strings.Contains(raw, "://") {
		u, e := url.Parse(raw)
		if e == nil {
			o.Scheme = u.Scheme
			o.Host = u.Hostname()
			o.Port, _ = strconv.Atoi(u.Port())
		}
	} else {
		if u, e := url.Parse(target); e == nil {
			o.Scheme = u.Scheme
		}
		host, port, e := net.SplitHostPort(address)
		if e == nil {
			o.Host = host
			o.Port, _ = strconv.Atoi(port)
		} else {
			o.Host = address
		}
	}
	if o.Scheme == "" {
		switch kind {
		case "fastcgi_pass", "php_fastcgi":
			o.Scheme = "fastcgi"
		case "uwsgi_pass":
			o.Scheme = "uwsgi"
		case "scgi_pass":
			o.Scheme = "scgi"
		case "grpc_pass":
			o.Scheme = "grpc"
		}
	}
	if o.Port == 0 {
		switch o.Scheme {
		case "http", "grpc", "h2c":
			o.Port = 80
		case "https", "grpcs":
			o.Port = 443
		}
	}
	if net.ParseIP(o.Host) != nil {
		o.Resolution = "literal"
	}
	if o.Host != "" && o.Port == 0 && o.Scheme == "" {
		o.Resolution = "reference"
	}
	return o
}
