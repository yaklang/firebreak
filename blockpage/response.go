// Package blockpage serves local representations of an Edge enforcement decision.
package blockpage

import (
	"bytes"
	"compress/gzip"
	"embed"
	"html/template"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/yaklang/firebreak/internal/uilang"
)

//go:embed page.html brand.html block-seal.svg
var assets embed.FS

var page = template.Must(template.ParseFS(assets, "page.html", "brand.html", "block-seal.svg"))

type pageState struct {
	uilang.Language
	Blocked, Passed bool
	Code            string
}

type pageBytes struct {
	plain, gzip []byte
}

// Cache only the bounded pairs of status code and supported language.
// Request headers and other visitor data must never become cache keys.
var pages [2][200]struct {
	once sync.Once
	data pageBytes
}

func rendered(code int, lang uilang.Language) pageBytes {
	var slot int
	if lang == uilang.English {
		slot = 1
	}
	entry := &pages[slot][code-400]
	entry.once.Do(func() {
		var plain, compressed bytes.Buffer
		if err := page.ExecuteTemplate(&plain, "page.html", pageState{Language: lang, Blocked: true, Code: strconv.Itoa(code)}); err != nil {
			panic(err) // Static embedded template with a three-digit status.
		}
		zw := gzip.NewWriter(&compressed)
		_, _ = zw.Write(plain.Bytes())
		_ = zw.Close()
		entry.data = pageBytes{plain.Bytes(), compressed.Bytes()}
	})
	return entry.data
}

func quality(item string) (string, float64) {
	name, params, err := mime.ParseMediaType(strings.TrimSpace(item))
	if err != nil {
		return "", 0
	}
	q := 1.0
	if value, ok := params["q"]; ok {
		q, err = strconv.ParseFloat(value, 64)
		if err != nil || !(q >= 0 && q <= 1) {
			q = 0
		}
	}
	return name, q
}

type format uint8

const (
	original format = iota
	htmlPage
	jsonMessage
	textMessage
)

// Prefer compact text for an unspecified representation. A more specific
// media range overrides a wildcard, including an explicit q=0 opt-out.
func preferred(r *http.Request) format {
	if r.Header.Get("Accept") == "" {
		return textMessage
	}
	offers := [...]struct {
		format       format
		media, group string
		specificity  int
		q            float64
	}{
		{format: textMessage, media: "text/plain", group: "text/*"},
		{format: htmlPage, media: "text/html", group: "text/*"},
		{format: jsonMessage, media: "application/json", group: "application/*"},
	}
	for _, value := range r.Header.Values("Accept") {
		for _, item := range strings.Split(value, ",") {
			name, q := quality(item)
			for i := range offers {
				o := &offers[i]
				var rank int
				switch name {
				case o.media:
					rank = 3
				case o.group:
					rank = 2
				case "*/*":
					rank = 1
				default:
					continue
				}
				if rank > o.specificity || rank == o.specificity && q > o.q {
					o.specificity, o.q = rank, q
				}
			}
		}
	}
	var best format
	var q float64
	var rank int
	for _, o := range offers {
		if o.q > 0 && (o.q > q || o.q == q && o.specificity > rank) {
			best, q, rank = o.format, o.q, o.specificity
		}
	}
	return best
}

func acceptsGzip(r *http.Request) bool {
	var wildcard float64
	for _, value := range r.Header.Values("Accept-Encoding") {
		for _, item := range strings.Split(value, ",") {
			name, q := quality(item)
			switch name {
			case "gzip":
				return q > 0
			case "*":
				wildcard = q
			}
		}
	}
	return wildcard > 0
}

func representation(r *http.Request, code int, f format, h http.Header) []byte {
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Add("Vary", "Accept, Accept-Encoding, Accept-Language")
	lang := uilang.Request(r.Header.Get("Accept-Language"))
	h.Set("Content-Language", string(lang))
	message := lang.Text("FireBreak 万径 · 止戈已拦截本次请求", "FireBreak blocked this request.")
	h.Del("Content-Encoding")
	if f == textMessage {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		return []byte(strconv.Itoa(code) + " " + http.StatusText(code) + "\n" + message + "\n")
	}
	if f == jsonMessage {
		h.Set("Content-Type", "application/json; charset=utf-8")
		return []byte(`{"error":"request_blocked","message":` + strconv.Quote(message) + `,"status":` + strconv.Itoa(code) + "}")
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	data := rendered(code, lang)
	if acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		return data.gzip
	}
	return data.plain
}

// Write selects the branded HTML, JSON or text response. False leaves the writer
// untouched, so callers can preserve their existing text or protocol response.
func Write(w http.ResponseWriter, r *http.Request, code int) bool {
	return write(w, r, code, false)
}

// WriteHTML is for handlers that already provide a specific machine response.
func WriteHTML(w http.ResponseWriter, r *http.Request, code int) bool {
	return write(w, r, code, true)
}

func write(w http.ResponseWriter, r *http.Request, code int, onlyHTML bool) bool {
	f := preferred(r)
	if code < 400 || code > 599 || f == original || (onlyHTML && f != htmlPage) {
		return false
	}
	body := representation(r, code, f, w.Header())
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return true
}

// Replace drops the blocked origin entity, including cookies, validators and
// trailers. Keep origin transport and CORS policy independent of the replacement entity.
func Replace(resp *http.Response, code int, headers map[string]string) bool {
	f := preferred(resp.Request)
	if f == original || code < 400 || code > 599 {
		return false
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	originHeaders := resp.Header
	resp.Header = make(http.Header)
	for k, values := range originHeaders {
		key := http.CanonicalHeaderKey(k)
		if strings.HasPrefix(key, "Access-Control-") || key == "Strict-Transport-Security" || key == "Vary" {
			resp.Header[key] = values
		}
	}
	for k, v := range headers {
		resp.Header.Set(k, v)
	}
	if code == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "" {
		resp.Header.Set("Retry-After", "1")
	}
	body := representation(resp.Request, code, f, resp.Header)
	resp.StatusCode = code
	resp.Status = strconv.Itoa(code) + " " + http.StatusText(code)
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.TransferEncoding = nil
	resp.Trailer = nil
	resp.Uncompressed = false
	resp.Body = http.NoBody
	if resp.Request.Method != http.MethodHead {
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return true
}

// Preview renders the entry form used only by the loopback example.
func Preview(w http.ResponseWriter, passed bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	lang := uilang.Process()
	w.Header().Set("Content-Language", string(lang))
	_ = page.ExecuteTemplate(w, "page.html", pageState{Language: lang, Passed: passed})
}
