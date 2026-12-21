package discovery

import (
	"gopkg.in/yaml.v3"
	"strings"
)

func traefikTLS(l *loader, root, n *yaml.Node, source Source) *TLSConfig {
	cfg := field(n, "tls")
	if cfg == nil {
		return nil
	}
	t := &TLSConfig{Mode: "terminate", Source: source, Resolver: value(field(cfg, "certResolver")), Options: value(field(cfg, "options"))}
	option := t.Options
	if option == "" {
		option = "default"
	}
	option = strings.TrimSuffix(option, "@file")
	opts := field(root, "tls", "options", option)
	if opts == nil && t.Options != "" {
		l.issue("tls_options_unresolved", "warning", "Referenced TLS options are absent from this configuration.", source)
	}
	t.MinVersion = value(field(opts, "minVersion"))
	t.MaxVersion = value(field(opts, "maxVersion"))
	t.Ciphers = stringList(field(opts, "cipherSuites"))
	t.ALPN = stringList(field(opts, "alpnProtocols"))
	t.ClientAuth = value(field(opts, "clientAuth", "clientAuthType"))
	t.CAFiles = stringList(field(opts, "clientAuth", "caFiles"))
	// Certificates are a shared store, not a proven per-router certificate match.
	for _, c := range sequence(field(root, "tls", "certificates")) {
		t.Certificates = append(t.Certificates, certificateRef(value(field(c, "certFile")), value(field(c, "keyFile"))))
	}
	return t
}
func traefikUpstreamTLS(root *yaml.Node, backend string, source Source) *TLSConfig {
	ref := value(field(root, "http", "services", backend, "loadBalancer", "serversTransport"))
	if ref == "" {
		return nil
	}
	n := field(root, "http", "serversTransports", strings.TrimSuffix(ref, "@file"))
	t := &TLSConfig{Mode: "originate", Source: source, Options: ref, ServerName: value(field(n, "serverName")), CAFiles: stringList(field(n, "rootCAs"))}
	if v := value(field(n, "insecureSkipVerify")); v != "" {
		b := v != "true"
		t.VerifyPeer = &b
	}
	for _, c := range sequence(field(n, "certificates")) {
		t.Certificates = append(t.Certificates, certificateRef(value(field(c, "certFile")), value(field(c, "keyFile"))))
	}
	return t
}
func envoyTLS(n *yaml.Node, source Source, mode string) *TLSConfig {
	if value(field(n, "name")) != "envoy.transport_sockets.tls" {
		return nil
	}
	cfg := field(n, "typed_config")
	common := field(cfg, "common_tls_context")
	params := field(common, "tls_params")
	t := &TLSConfig{Mode: mode, Source: source, MinVersion: value(field(params, "tls_minimum_protocol_version")), MaxVersion: value(field(params, "tls_maximum_protocol_version")), Ciphers: stringList(field(params, "cipher_suites")), ALPN: stringList(field(common, "alpn_protocols")), ServerName: value(field(cfg, "sni"))}
	if value(field(cfg, "require_client_certificate")) == "true" {
		t.ClientAuth = "required"
	}
	for _, c := range sequence(field(common, "tls_certificates")) {
		ref := certificateRef(value(field(c, "certificate_chain", "filename")), value(field(c, "private_key", "filename")))
		ref.InlineCertificate = field(c, "certificate_chain", "inline_string") != nil || field(c, "certificate_chain", "inline_bytes") != nil
		ref.InlineKey = field(c, "private_key", "inline_string") != nil || field(c, "private_key", "inline_bytes") != nil
		t.Certificates = append(t.Certificates, ref)
	}
	trust := field(common, "validation_context", "trusted_ca")
	if trust == nil {
		trust = field(common, "combined_validation_context", "default_validation_context", "trusted_ca")
	}
	if f := value(field(trust, "filename")); f != "" {
		t.CAFiles = []string{f}
	}
	t.InlineTrust = field(trust, "inline_string") != nil || field(trust, "inline_bytes") != nil
	if mode == "originate" && (trust != nil) {
		b := true
		t.VerifyPeer = &b
	}
	if field(common, "tls_certificate_sds_secret_configs") != nil || field(common, "validation_context_sds_secret_config") != nil {
		t.Options = "dynamic_sds"
	}
	return t
}
