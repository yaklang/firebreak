package policy

import (
	"net/http"
	"strings"
	"testing"
)

func TestNativeMatchers(t *testing.T) {
	for _, tc := range []struct{ name, source, engine string }{
		{"FireTpl", BuildPathFireTpl("test-admin-prefix", "Admin Prefix", "/admin", false, "block").Source, "firetpl"},
		{"Suricata", `alert http any any -> any any (msg:"admin probe"; flow:established,to_server; http.uri; content:"/admin"; startswith; sid:1000001; rev:1;)`, "suricata"},
		{"Yak", `match = func(req) { return str.HasPrefix(req.path, "/admin") && str.EqualFold(req.method, "GET") }`, "yak"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := BuildPathFireTpl("base", "Base", "/", false, "block")
			d.Engine = tc.engine
			d.Source = tc.source
			fn, err := Compile(d)
			if err != nil {
				t.Fatal(err)
			}
			for _, sample := range []struct {
				path string
				want bool
			}{{"/admin/users", true}, {"/docs", false}} {
				ok, err := fn(Sample{IP: "192.0.2.1", Host: "example.test", Path: sample.path, Method: "GET"})
				if err != nil || ok != sample.want {
					t.Fatalf("%s matched=%v want=%v err=%v", sample.path, ok, sample.want, err)
				}
			}
		})
	}
}
func TestNativeHTTPBodyBeyondPacketSize(t *testing.T) {
	d := BuildPathFireTpl("suri-body", "Suricata Body", "/", false, "block")
	d.Engine = "suricata"
	d.Source = `alert http any any -> any any (http.request_body; content:"blocked-marker"; sid:1000002; rev:1;)`
	fn, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := fn(Sample{IP: "2001:db8::1", Host: "example.test", Path: "/upload", Method: "POST", Body: strings.Repeat("x", 100000) + "blocked-marker"})
	if err != nil || !ok {
		t.Fatalf("large body not inspected: %v %v", ok, err)
	}
}
func TestRejectUnsupportedSources(t *testing.T) {
	for _, tc := range []struct{ engine, source string }{
		{"legacy-engine", `path:/admin`},
		{"yak", `match = func(req) { return os.ReadFile("/etc/passwd") }`},
		{"yak", `match = func(req) { for {} }`},
		{"suricata", `alert http any any -> any any (flowbits:set,attack; sid:1;)`},
	} {
		d := BuildPathFireTpl("reject", "Reject", "/", false, "block")
		d.Engine = tc.engine
		d.Source = tc.source
		if _, err := Compile(d); err == nil {
			t.Fatalf("unsupported engine/source accepted: %s %s", tc.engine, tc.source)
		}
	}
}

func TestSuricata7TransformsAndETProVariables(t *testing.T) {
	cases := []struct {
		name   string
		source string
		hit    Sample
		miss   Sample
	}{
		{
			name:   "strip_whitespace-and-HOME_NET",
			source: `alert http any any -> $HOME_NET any (msg:"LiteLLM CVE-2026-35029"; flow:established,to_server; http.uri; bsize:14; content:"/config/update"; http.request_body; strip_whitespace; content:"|22|LANGFUSE_PUBLIC_KEY|22 3a 22|os.environ/"; http.method; content:"POST"; sid:2069192; rev:2;)`,
			hit:    Sample{IP: "203.0.113.10", Host: "llm.example.test", Method: "POST", Path: "/config/update", Body: `{ "LANGFUSE_PUBLIC_KEY" : "os.environ/A" }`},
			miss:   Sample{IP: "203.0.113.10", Host: "llm.example.test", Method: "POST", Path: "/config/update", Body: `{"model":"gpt-4o"}`},
		},
		{
			name:   "header_lowercase-and-EXTERNAL_NET",
			source: `alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Jenkins CLI"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/cli"; startswith; http.header; header_lowercase; content:"side|3a 20|upload"; sid:2025376; rev:6;)`,
			hit:    Sample{IP: "203.0.113.11", Host: "ci.example.test", Method: "POST", Path: "/cli", Headers: map[string][]string{"Side": {"upload"}}},
			miss:   Sample{IP: "203.0.113.11", Host: "ci.example.test", Method: "POST", Path: "/cli", Headers: map[string][]string{"Side": {"download"}}},
		},
		{
			name:   "http1-and-request_auth_unrecognized-and-to_lowercase",
			source: `alert http1 any any -> any any (msg:"Unrecognized Auth"; flow:established,to_server; app-layer-event:http.request_auth_unrecognized; http.header_names; to_lowercase; content:"|0d 0a|x-channel-code"; sid:2055539; rev:1;)`,
			hit:    Sample{IP: "203.0.113.12", Host: "api.example.test", Method: "GET", Path: "/v1/me", Headers: map[string][]string{"Authorization": {"rawtoken"}, "X-Channel-Code": {"1"}}},
			miss:   Sample{IP: "203.0.113.12", Host: "api.example.test", Method: "GET", Path: "/v1/me", Headers: map[string][]string{"Authorization": {"Bearer ok"}, "X-Channel-Code": {"1"}}},
		},
		{
			name:   "http.request_header-and-url_decode",
			source: `alert http any any -> any any (msg:"Decoded URI + Request Header"; http.uri; url_decode; to_lowercase; content:"/admin/panel"; http.request_header; content:"X-Debug-Bypass: true"; sid:2099001; rev:1;)`,
			hit:    Sample{IP: "203.0.113.13", Host: "app.example.test", Method: "GET", Path: "/Admin/%50anel", Headers: map[string][]string{"X-Debug-Bypass": {"true"}}},
			miss:   Sample{IP: "203.0.113.13", Host: "app.example.test", Method: "GET", Path: "/Admin/%50anel", Headers: map[string][]string{"X-Debug-Bypass": {"false"}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := BuildPathFireTpl("suri-test", "Suricata Test", "/", false, "block")
			d.Engine = "suricata"
			d.Source = tc.source
			fn, err := Compile(d)
			if err != nil {
				t.Fatalf("compile failed: %v", err)
			}
			if ok, err := fn(tc.hit); err != nil || !ok {
				t.Fatalf("expected hit match, got matched=%v err=%v", ok, err)
			}
			if ok, err := fn(tc.miss); err != nil || ok {
				t.Fatalf("expected miss non-match, got matched=%v err=%v", ok, err)
			}
		})
	}
}

func TestSampleFromHTTPRequestPreservesDoubleEncodedRawURI(t *testing.T) {
	req, err := http.NewRequest("GET", "http://app.example.test/static/%252e%252e%252fconfig.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	sample := SampleFromHTTPRequest(req, "203.0.113.11", nil)
	if !strings.Contains(strings.ToLower(sample.Path), "%252e%252e%252f") {
		t.Fatalf("expected double-encoded raw URI to be preserved, got %q", sample.Path)
	}
}
