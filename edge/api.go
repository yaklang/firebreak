package edge

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/contracts"
)

func local(addr string) bool {
	h, port, err := net.SplitHostPort(addr)
	if _, e := strconv.ParseUint(port, 10, 16); e != nil {
		return false
	}
	return err == nil && net.ParseIP(h).IsLoopback()
}
func reply(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if media != "application/json" || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "请求格式错误", 400)
		return false
	}
	return true
}

// Admin returns a separate local listener handler. UI assets contain no secrets.
// The business handler is App itself and never dispatches to Admin.
func (a *App) Admin(token string, ui http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, a.Status()) })
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		e, err := a.store.recent()
		if err != nil {
			http.Error(w, "读取事件失败", 500)
			return
		}
		reply(w, 200, e)
	})
	mux.HandleFunc("PUT /api/policy", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			contracts.Policy
			Enforce *bool `json:"enforce"`
		}
		if !decode(w, r, &input) {
			return
		}
		c := input.Policy
		if input.Enforce != nil {
			c.Enforce = *input.Enforce
		} else if c.Mode == contracts.WAF {
			current := a.Current()
			c.Enforce = current.Mode != contracts.WAF || current.Enforce
		}
		if err := a.Apply(c); err != nil {
			code := 400
			if errors.Is(err, ErrConflict) {
				code = 409
			}
			http.Error(w, err.Error(), code)
			return
		}
		reply(w, 200, a.Current())
	})
	mux.HandleFunc("POST /api/reviews", func(w http.ResponseWriter, r *http.Request) {
		var review Review
		if !decode(w, r, &review) {
			return
		}
		f, err := a.Review(review)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		reply(w, 201, f)
	})
	return localOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ui != nil && !strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodGet {
			ui.ServeHTTP(w, r)
			return
		}
		if len(token) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "需要本机管理令牌", 401)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}
func localOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
		if !local(r.RemoteAddr) || !local(r.Host) || r.URL.IsAbs() {
			http.Error(w, "仅限本机", 403)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "来源不匹配", 403)
			return
		}
		h.ServeHTTP(w, r)
	})
}
