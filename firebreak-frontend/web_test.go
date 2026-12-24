package frontend

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestCommunityEntryAndAssetCache(t *testing.T) {
	if _, err := fs.Stat(files, "static/assets"); err != nil {
		if _, err := Handler(); err == nil {
			t.Fatal("missing UI must fail at startup")
		}
		return
	}
	h, err := Handler()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: HTTP %d", path, w.Code)
		}
		return w
	}
	first, second := get("/"), get("/")
	index := first.Body.String()
	nonce := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(index)
	if len(nonce) != 2 || strings.Contains(second.Body.String(), nonce[1]) || strings.Count(first.Header().Get("Content-Security-Policy"), "'nonce-"+nonce[1]+"'") != 2 || strings.Contains(index, "__ENTRY__") || strings.Contains(index, "__CSS__") {
		t.Fatal("bad entry nonce or version")
	}
	urls := regexp.MustCompile(`/assets/(?:console-[\w-]+\.js|style-[\w-]+\.css)`).FindAllString(index, -1)
	if len(urls) != 2 {
		t.Fatal("missing build IDs")
	}
	for _, u := range urls {
		if !strings.Contains(second.Body.String(), u) || !strings.Contains(get(u).Header().Get("Cache-Control"), "immutable") {
			t.Fatal("entry not versioned")
		}
	}
	for _, u := range []string{"/", "/portal.json"} {
		if get(u).Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unversioned response cached")
		}
	}
}
