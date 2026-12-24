package engine

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

func TestSecVecWholePathAdmission(t *testing.T) {
	for _, tc := range []struct {
		path   string
		keep   bool
		static bool
	}{
		{"/.env", true, false},
		{"/project/.git/config", true, false},
		{"/project/.config/logo.svg", true, false},
		{"/project/.well-known/.config/info", true, false},
		{"/site/config.SQL.GZ", true, false},
		{"/docs/WP-Config.php.bak", true, false},
		{"/v2/_catalog", true, false},
		{"/.well-known/security.txt", false, false},
		{"/.well-known/openid-configuration", false, false},
		{"/.well-known/logo.png", false, true},
		{"/catalog/image_001.png", false, true},
		{"/v2/preferences", false, false},
		{"/manual/database.yml.example", false, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			d := dissectHTTPRequestForSecVec(req, policy.Sample{Method: req.Method, Host: req.Host, Path: tc.path}, nil, nil, false)
			kept := 0
			for _, c := range d.candidates {
				if c.loc == secvec.LocPath && c.name == "_uri_path" {
					kept++
					if c.value != tc.path {
						t.Errorf("path changed to %q", c.value)
					}
				}
			}
			if (kept == 1) != tc.keep || kept > 1 || d.staticFastPath != tc.static {
				t.Errorf("got %d paths, static=%t, want keep=%t, static=%t", kept, d.staticFastPath, tc.keep, tc.static)
			}
		})
	}
}

func TestSecVecCallbackAdmission(t *testing.T) {
	for _, tc := range []struct {
		value string
		skip  bool
	}{
		{"call_user_func", false}, {"CALL_USER_FUNC_ARRAY", false}, {"invokefunction", false},
		{"search", true}, {"proc_opening", true}, {"image_001.png", true}, {"1234", true},
	} {
		if got := shouldFastSkipCleanScalar("function", tc.value); got != tc.skip {
			t.Errorf("%q skip=%t, want %t", tc.value, got, tc.skip)
		}
	}
}
