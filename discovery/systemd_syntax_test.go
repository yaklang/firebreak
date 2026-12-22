package discovery

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSystemdUnitSyntax(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{`/usr/sbin/nginx -c "/opt/custom config/nginx.conf"`, []string{"/usr/sbin/nginx", "-c", "/opt/custom config/nginx.conf"}},
		{`/bin/caddy --config /opt/config\sdir/Caddyfile`, []string{"/bin/caddy", "--config", "/opt/config dir/Caddyfile"}},
		{`nginx -c /opt/\x41\101\u7ad9\U000070b9.conf`, []string{"nginx", "-c", "/opt/AA站点.conf"}},
		{`nginx "" '#' ';'`, []string{"nginx", "", "#", ";"}},
	} {
		got, err := systemdWords(tc.input)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%q: %#v %v", tc.input, got, err)
		}
	}
	for _, s := range []string{`nginx "unfinished`, `nginx "closed"suffix`, `nginx \x00`, `nginx \z`} {
		if _, e := systemdWords(s); e == nil {
			t.Fatalf("accepted invalid %q", s)
		}
	}
	l, _ := newLoader(context.Background(), Options{})
	s := parseSystemdUnitFile(l, []byte("[Service]\nExecStart=/bin/false\nExecStart=\nExecStart=/usr/sbin/nginx \\\n# ignored continuation comment\n ; ignored too\n -c \"/opt/config dir/nginx.conf\"\n"), Source{})
	if s.Engine != "nginx" || s.ConfigPath != "/opt/config dir/nginx.conf" {
		t.Fatalf("reset/continuation lost: %+v", s)
	}
	s = parseSystemdUnitFile(l, []byte("[Service]\nExecStart=/usr/bin/caddy --config $CONFIG\n"), Source{})
	if s.ConfigPath != "" {
		t.Fatal("expanded environment without evidence")
	}
}
func TestUpstreamRealUnits(t *testing.T) {
	cases := map[string]struct{ exe, engine, config string }{
		"raw/caddyserver/dist/init/caddy.service":                       {"/usr/bin/caddy", "caddy", "/etc/caddy/Caddyfile"},
		"raw/caddyserver/dist/init/caddy-api.service":                   {"/usr/bin/caddy", "caddy", ""},
		"raw/mastodon/mastodon/dist/mastodon-streaming@.service":        {"/usr/bin/node", "node", ""},
		"raw/matrix-org/synapse/contrib/systemd/matrix-synapse.service": {"/home/synapse/synapse/env/bin/python", "python", ""},
	}
	for path, want := range cases {
		t.Run(path, func(t *testing.T) {
			data, e := os.ReadFile(filepath.Join(upstreamRoot(t), path))
			if e != nil {
				t.Fatal(e)
			}
			l, _ := newLoader(context.Background(), Options{})
			s := parseSystemdUnitFile(l, data, Source{path, 1})
			if s.Executable != want.exe || s.Engine != want.engine || s.ConfigPath != want.config {
				t.Fatalf("wrong upstream unit: %+v", s)
			}
		})
	}
}
func FuzzSystemdUnitSyntax(f *testing.F) {
	for _, item := range upstreamManifest(f) {
		if !strings.HasSuffix(item.Path, ".service") {
			continue
		}
		data, e := os.ReadFile(filepath.Join(upstreamRoot(f), item.LocalPath))
		if e != nil {
			f.Fatal(e)
		}
		f.Add(string(data))
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 65536 {
			t.Skip()
		}
		l, _ := newLoader(context.Background(), Options{})
		_ = parseSystemdUnitFile(l, []byte(data), Source{})
	})
}
