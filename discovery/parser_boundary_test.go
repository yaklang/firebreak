package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The same corpus is independently validated by upstream executables in Docker.
// Roots/names are checked, not only accept/reject, so token corruption is visible.
func TestNativeGrammarBoundaryCorpus(t *testing.T) {
	data, err := os.ReadFile("../testdata/parser-boundaries.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Engine, ID, Text, Extension, Root string
		Invalid                           bool
		Names                             []string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Engine+"/"+tc.ID, func(t *testing.T) {
			ext := tc.Extension
			if ext == "" {
				ext = "conf"
			}
			name := filepath.Join(t.TempDir(), "config."+ext)
			if err := os.WriteFile(name, []byte(tc.Text), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := Discover(context.Background(), Options{NoRuntime: true, NoScan: true, NoServices: true, NoContainers: true, Configs: []ConfigInput{{Engine: tc.Engine, Path: name}}})
			if err != nil {
				t.Fatal(err)
			}
			syntax := false
			for _, f := range r.Findings {
				syntax = syntax || f.Code == "config_syntax" || f.Code == "config_structure"
			}
			if syntax != tc.Invalid {
				t.Fatalf("invalid=%v, findings=%+v", tc.Invalid, r.Findings)
			}
			if tc.Invalid {
				return
			}
			if len(r.Sites) != 1 {
				t.Fatalf("expected one site, got %+v; findings=%+v", r.Sites, r.Findings)
			}
			site := r.Sites[0]
			if tc.Root != "" && site.DocumentRoot != tc.Root {
				t.Fatalf("root %q, want %q", site.DocumentRoot, tc.Root)
			}
			for _, want := range tc.Names {
				found := false
				for _, name := range site.Names {
					found = found || name == want
				}
				if !found {
					t.Errorf("missing %q in %v", want, site.Names)
				}
			}
		})
	}
}

func TestStrictJSONFormat(t *testing.T) {
	for _, input := range []string{`{key: "value"}`, `{"key":1,}`, `{"key":1,"key":2}`, `{"key":1} {}`, `{"key":NaN}`, `{"key":01}`, `{"key":"bad\q"}`, `{"key": [1,]}`} {
		l, _ := newLoader(context.Background(), Options{})
		if n := structuredData(l, []byte(input), Source{"config.json", 1}); n != nil {
			t.Errorf("accepted non-JSON/ambiguous JSON: %s", input)
		}
	}
	l, _ := newLoader(context.Background(), Options{})
	n := structuredData(l, []byte("{\n\"root\":\"C:\\\\sites\\u0020web\",\"enabled\":true,\"list\":[1,null]}"), Source{"config.json", 1})
	if n == nil || value(field(n, "root")) != `C:\sites web` {
		t.Fatalf("lost JSON string semantics: %+v", n)
	}
}

func TestTraefikMatcherAST(t *testing.T) {
	cases := []struct {
		rule             string
		hosts            []string
		dynamic, invalid bool
	}{
		{"Host(`a.test`) && (PathPrefix(`/api`) || Host(\"b.test\"))", []string{"a.test", "b.test"}, false, false},
		{"Header(`X-Note`, `Host(\"fake.test\")`) && Host(`real.test`)", []string{"real.test"}, false, false},
		{"!Host(`excluded.test`) && Host(`allowed.test`)", []string{"allowed.test"}, false, false},
		{"HostRegexp(`.*\\.example`) || Host(`static.test`)", []string{"static.test"}, true, false},
		{"Host(`a.test`) + Host(`b.test`)", nil, false, true},
		{"Host(os.Getenv(`HOST`))", nil, false, true},
		{"Host(`a.test`", nil, false, true},
		{"Host()", nil, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			hosts, dynamic, err := parseTraefikRule(tc.rule)
			if (err != nil) != tc.invalid || !reflect.DeepEqual(hosts, tc.hosts) || dynamic != tc.dynamic {
				t.Fatalf("hosts=%v dynamic=%v err=%v", hosts, dynamic, err)
			}
		})
	}
}

func TestApacheVariablesAreSinglePass(t *testing.T) {
	defs := map[string]string{"BASE": "/srv/sites", "NESTED": "${BASE}", "EMPTY": ""}
	for input, want := range map[string]string{
		"${BASE}/a": "/srv/sites/a", "${UNKNOWN}/a": "${UNKNOWN}/a", "${NESTED}/a": "${BASE}/a", "${EMPTY}/a": "/a", "${BASE": "${BASE", "$BASE": "$BASE",
	} {
		if got := apacheVariables(input, defs); got != want {
			t.Errorf("%q => %q, want %q", input, got, want)
		}
	}
}

func TestNginxProcessTitleWithSpaces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom config")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "entry.nginx")
	if err := os.WriteFile(config, []byte("events {}"), 0600); err != nil {
		t.Fatal(err)
	}
	p := Process{Name: "nginx", Args: []string{"nginx: master process nginx -c " + config + " -p " + dir}}
	name, prefix := processConfig(p)
	if name != config || prefix != dir {
		t.Fatalf("config=%q prefix=%q", name, prefix)
	}
	// Normal argv already retains spaces and is never shell-split.
	p.Args = []string{"nginx", "-c", config, "-p", dir}
	name, prefix = processConfig(p)
	if name != config || prefix != dir {
		t.Fatalf("structured argv corrupted: %q %q", name, prefix)
	}
	relative := filepath.Join(dir, "entry with space.conf")
	if err := os.WriteFile(relative, []byte("events {}"), 0600); err != nil {
		t.Fatal(err)
	}
	p.Args = []string{"nginx: master process nginx -p " + dir + " -c entry with space.conf"}
	name, prefix = processConfig(p)
	if name != relative || prefix != dir {
		t.Fatalf("relative title path: %q %q", name, prefix)
	}
	// Multiple existing interpretations must never attach a PID to the wrong file.
	if err := os.WriteFile(filepath.Join(dir, "entry"), []byte("events {}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ambiguous := resolvedStartupArgs(p); !ambiguous {
		t.Fatal("ambiguous process title accepted")
	}
	if err := os.WriteFile(relative, []byte("events {} http { server { listen 8080; server_name ambiguous.test; } }"), 0600); err != nil {
		t.Fatal(err)
	}
	p.PID = 52
	r, err := Discover(context.Background(), Options{NoScan: true, NoServices: true, NoContainers: true, Configs: []ConfigInput{{Engine: "nginx", Path: relative}}, Collector: fixedCollector{snapshot: Snapshot{Complete: true, Processes: []Process{p}, Listeners: []Listener{{PID: 52, Address: "0.0.0.0", Port: 8080}}}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Findings {
		found = found || f.Code == "config_path_ambiguous"
	}
	if !found || r.State != "partial" || len(r.Sites) != 1 || r.Sites[0].Runtime != "not_observed" {
		t.Fatalf("ambiguous path must not claim ownership: %+v", r)
	}
}

func TestWildcardAddressFamilyEvidence(t *testing.T) {
	for _, tc := range []struct {
		configured, observed string
		any, want            bool
	}{
		{"0.0.0.0", "::", true, true}, {"0.0.0.0", "127.0.0.1", true, true},
		{"0.0.0.0", "::", false, false}, {"::", "0.0.0.0", false, false},
		{"127.0.0.1", "::", false, false}, {"127.0.0.1", "127.0.0.2", false, false},
	} {
		if got := bindingMatchesAddress(Binding{Address: tc.configured, AnyAddressFamily: tc.any}, tc.observed); got != tc.want {
			t.Errorf("%+v => %v", tc, got)
		}
	}
}

func FuzzTraefikMatcher(f *testing.F) {
	f.Add("Host(`a.test`) && !Host(`b.test`)")
	f.Add("Header(`x`, `Host(\"text\")`)")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 16384 {
			t.Skip()
		}
		parseTraefikRule(s)
	})
}
func FuzzHAProxyWords(f *testing.F) {
	f.Add(`acl site hdr(host) -i "a."'test' # comment`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 16384 || strings.ContainsAny(s, "\r\n") {
			t.Skip()
		}
		haproxyWords(s)
	})
}

func TestXMLDocumentBoundaries(t *testing.T) {
	for _, input := range []string{`<Server/><Server/>`, `<Server port="8080" port="9090"/>`, `text<Server/>`, `<Server/>text`, ``} {
		l, _ := newLoader(context.Background(), Options{})
		if readXML(l, []byte(input), Source{"server.xml", 1}) != nil {
			t.Errorf("accepted malformed XML document: %s", input)
		}
	}
	l, _ := newLoader(context.Background(), Options{})
	root := readXML(l, []byte(`<Server xmlns:foreign="urn:test" port="8080" foreign:port="9090"><Host name="a&amp;b.test"/></Server>`), Source{"server.xml", 1})
	if root == nil || root.child("Server").attrs["port"] != "8080" || root.child("Server").child("Host").attrs["name"] != "a&b.test" {
		t.Fatal("lost XML namespace/entity semantics")
	}
}
