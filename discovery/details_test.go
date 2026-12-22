package discovery

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNginxUpstreamTLSInheritance(t *testing.T) {
	data := `http {
 proxy_ssl_name http.example.test;
 proxy_ssl_protocols TLSv1.2;
 server { listen 443 ssl; ssl_certificate data:PUBLIC; ssl_certificate_key data:PRIVATE;
 proxy_ssl_server_name on;
 location /one { proxy_pass https://127.0.0.1:8443; }
 location /two { proxy_ssl_name two.example.test; proxy_ssl_protocols TLSv1.3;
   location /two/nested { proxy_pass https://127.0.0.1:9443; }
 }
 }} `
	nodes, e := parseNginx(data, "inherit.conf", 32)
	if e != nil {
		t.Fatal(e)
	}
	l, _ := newLoader(context.Background(), Options{})
	sites := nginxSites(l, "test", nodes[0].children)
	if len(sites) != 1 {
		t.Fatal(len(sites))
	}
	completeSiteDetails(l, &sites[0])
	routes := sites[0].Routes
	if len(routes) != 2 {
		t.Fatal(routes)
	}
	for i, want := range []struct{ name, protocol string }{{"http.example.test", "TLSv1.2"}, {"two.example.test", "TLSv1.3"}} {
		tls := routes[i].TLS
		if tls == nil || tls.ServerName != want.name || !reflect.DeepEqual(tls.ProtocolPolicy, []string{want.protocol}) || tls.SendSNI == nil || !*tls.SendSNI {
			t.Fatalf("wrong inheritance: %+v", tls)
		}
	}
	encoded, _ := json.Marshal(sites)
	if strings.Contains(string(encoded), "data:PRIVATE") || strings.Contains(string(encoded), "data:PUBLIC") {
		t.Fatal("inline certificate material leaked")
	}
	if !sites[0].TLSConfigurations[0].Certificates[0].InlineKey {
		t.Fatal("inline presence lost")
	}
}
func TestOriginUnixSocketsAndCredentials(t *testing.T) {
	for _, raw := range []string{"unix:/run/app.sock|fcgi://localhost/", "unix//run/app.sock", "http://unix:/run/app.sock:/api"} {
		o := parseOrigin(raw, raw, "reverse_proxy", Source{})
		if o.Socket != "/run/app.sock" || o.Resolution != "literal" {
			t.Fatalf("bad unix origin %+v", o)
		}
	}
	o := parseOrigin("https://user:secret@example.test:8443/path?token=secret#secret", "", "reverse_proxy", Source{})
	data, _ := json.Marshal(o)
	if strings.Contains(string(data), "secret") || o.Host != "example.test" || o.Port != 8443 {
		t.Fatal("credential removal or URL parsing failed")
	}
}
