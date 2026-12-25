// Package frontend embeds the local Community Edition console.
package frontend

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/yaklang/firebreak/internal/uilang"
)

//go:generate npm ci --no-audit --no-fund
//go:generate npm run build
//go:embed static
var files embed.FS

// Handler refuses to launch a console without its matching generated bundle.
func Handler() (http.Handler, error) {
	root, err := fs.Sub(files, "static")
	if err != nil {
		return nil, err
	}
	// The browser gets a link only. Never pass account or local credentials to
	// the online portal. The operator can copy and inspect each summary.
	portal := ""
	if u, err := url.Parse(os.Getenv("FIREBREAK_COMMUNITY_URL")); err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		portal = u.String()
	}
	mux := http.NewServeMux()
	js, _ := fs.Glob(root, "assets/console-*.js")
	css, _ := fs.Glob(root, "assets/style-*.css")
	if len(js) != 1 || len(css) != 1 {
		return nil, errors.New(uilang.Process().Text("社区版前端未构建或存在多个入口，请在仓库根目录运行 make build 后重新启动", "Missing or ambiguous console assets. Run make build at the repository root, then restart."))
	}
	index, err := fs.ReadFile(root, "index.html")
	if err != nil {
		return nil, err
	}
	index = bytes.ReplaceAll(index, []byte("__ENTRY__"), []byte(js[0]))
	index = bytes.ReplaceAll(index, []byte("__CSS__"), []byte(css[0]))
	// Only this page's bootstrap and Radix's scroll lock may use the nonce.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		var buf [18]byte
		if _, err := rand.Read(buf[:]); err != nil {
			http.Error(w, "Unable to load UI", 500)
			return
		}
		nonce := base64.RawStdEncoding.EncodeToString(buf[:])
		if policy := w.Header().Get("Content-Security-Policy"); policy != "" {
			w.Header().Set("Content-Security-Policy", policy+"; style-src 'self' 'nonce-"+nonce+"'; script-src 'self' 'nonce-"+nonce+"'")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bytes.ReplaceAll(index, []byte("__STYLE_NONCE__"), []byte(nonce)))
	})
	static := http.FileServer(http.FS(root))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		// The Edge defaults to no-store. Only cache public build artifacts,
		// never HTML, API responses, or unversioned entry points.
		path := r.URL.Path
		switch {
		case path == "/"+js[0], path == "/"+css[0],
			strings.HasPrefix(path, "/assets/assets/") && strings.HasSuffix(path, ".js"),
			strings.HasPrefix(path, "/assets/") && strings.HasSuffix(path, ".woff2"):
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		case path == "/mark.svg":
			w.Header().Set("Cache-Control", "private, max-age=86400")
		}
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /portal.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"url": portal})
	})
	return mux, nil
}
