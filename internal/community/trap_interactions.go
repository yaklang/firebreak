package community

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
	hp "github.com/yaklang/firebreak/internal/honeypot"
)

var legacyStageLabels = map[string]string{"catalog": "打开服务目录", "schema": "从目录继续读取接口定义", "release": "查看构建归档", "manifest": "从归档继续访问版本清单", "submission": "尝试认证", "overview": "查看概览", "history": "读取历史记录", "detail": "查看详情"}

var secretValue = regexp.MustCompile(`(?i)token|secret|passwd|password|auth|session|cookie|bearer|api[_-]?key|[a-z0-9_-]{36}|@`)

func safeTrail(path string) string {
	p := logPath(path)
	if secretValue.MatchString(p) || len(p) > 192 {
		return "/…"
	}
	return p
}

// Reconstruct the request after matching. Never pass through business
// headers, authorization, cookies, query parameters or login submissions.
func isolatedRequest(r *http.Request, ip string, signals []string) *http.Request {
	u := &url.URL{Path: r.URL.Path}
	q := &http.Request{Method: r.Method, URL: u, RequestURI: u.EscapedPath(), Host: r.Host,
		Header: http.Header{}, RemoteAddr: net.JoinHostPort(ip, "0"), Body: http.NoBody}
	if ua := r.UserAgent(); ua != "" && len(ua) <= 512 {
		q.Header.Set("User-Agent", ua)
	}
	if len(signals) > 0 {
		fields := url.Values{}
		for _, key := range signals {
			fields.Set(signalNames[key], "[redacted]")
		}
		data := fields.Encode()
		q.Body = io.NopCloser(strings.NewReader(data))
		q.ContentLength = int64(len(data))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return q.WithContext(context.WithoutCancel(r.Context()))
}

// The shared diagnostics script classifies its own bounded probe. Read only
// this signed endpoint, never a business request or a login form. Respect
// ParseReport's per-field limit so long probes do not drop the entire report.
func attachProbe(w http.ResponseWriter, r, q *http.Request) {
	if r.Method != "POST" || r.Body == nil || r.Header.Get("Content-Encoding") != "" {
		return
	}
	media, _, _ := strings.Cut(strings.ToLower(r.Header.Get("Content-Type")), ";")
	if media != "application/json" && media != "text/plain" {
		return
	}
	ctl := http.NewResponseController(w)
	if ctl.SetReadDeadline(time.Now().Add(500*time.Millisecond)) == nil {
		defer ctl.SetReadDeadline(time.Time{})
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if err != nil {
		return
	}
	if len(data) > 1024 {
		data = data[:1021]
		// Up to three bytes can belong to an incomplete final rune.
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(data); i++ {
			data = data[:len(data)-1]
		}
		data = append(data, '.', '.', '.')
	}
	if !utf8.Valid(data) {
		return
	}
	q.Body = io.NopCloser(bytes.NewReader(data))
	q.ContentLength = int64(len(data))
	q.Header.Set("Content-Type", media)
}

func isolatedHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Referrer-Policy", "no-referrer")
}
func (d *managedDecoys) landing(plan, ip string, w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" || !d.wantsEntry(plan, r.URL.Path) {
		return false
	}
	const body = "<!doctype html><title>Service</title><main>Service available</main>"
	res := &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
	d.inject(plan, ip, res)
	defer res.Body.Close()
	for k, v := range res.Header {
		w.Header()[k] = v
	}
	isolatedHeaders(w.Header())
	_, _ = io.Copy(w, res.Body)
	return true
}

type packageReply struct {
	headers http.Header
	code    int
	bytes.Buffer
}

func (b *packageReply) Header() http.Header { return b.headers }
func (b *packageReply) WriteHeader(code int) {
	if b.code == 0 {
		b.code = code
	}
}
func (b *packageReply) Write(v []byte) (int, error) { b.WriteHeader(200); return b.Buffer.Write(v) }
func (b *packageReply) send(w http.ResponseWriter, method string) {
	isolatedHeaders(w.Header())
	typ := b.headers.Get("Content-Type")
	media, _, _ := strings.Cut(strings.ToLower(typ), ";")
	// JS and other non-document assets are inert text on a protected origin.
	switch media {
	case "text/html", "text/plain", "application/json", "text/css":
	default:
		typ = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", typ)
	w.WriteHeader(b.code)
	if method != "HEAD" {
		_, _ = w.Write(b.Bytes())
	}
}
func (d *managedDecoys) servePackage(v *routeSet, m mount, ip string, w http.ResponseWriter, r *http.Request) bool {
	l := m.live
	if m.Fault != "" || l == nil {
		for _, p := range m.reserved() {
			if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p+"/") {
				http.NotFound(w, r)
				return true
			}
		}
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		for _, p := range m.reserved() {
			if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p+"/") {
				http.NotFound(w, r)
				return true
			}
		}
		return false
	}
	matched, ok := l.view.Trigger(r)
	if !ok {
		for _, p := range l.routes {
			if r.URL.Path == p.Path || p.Match == "prefix" && strings.HasPrefix(r.URL.Path, p.Path+"/") {
				isolatedHeaders(w.Header())
				w.WriteHeader(http.StatusMethodNotAllowed)
				return true
			}
		}
		if r.URL.Path == m.Path || strings.HasPrefix(r.URL.Path, m.Path+"/") {
			http.NotFound(w, r)
			return true
		}
		return false
	}
	channel, route := matched.Route()
	if channel == "" {
		matched.Deny(w)
		return true
	}
	ip = canonicalIP(ip)
	if ip == "" {
		matched.Deny(w)
		return true
	}
	c := newVisit(r, v.site, ip, m)
	if (l.pkg.Retired || m.Auto.legacy()) && !matched.EntryOnly() {
		c = captureVisit(w, r, v.site, ip, m)
	}
	result := packageReply{headers: http.Header{}}
	req := isolatedRequest(r, ip, c.Signals)
	if l.pkg.Builtin && l.pkg.pkg.Meta.ID == "agent-api-lure" && channel == "path" && route == "/api/v1/ops/diag" && !matched.EntryOnly() {
		attachProbe(w, r, req)
	}
	matched.ServeObserved(&result, req, func(e hp.CaptureEvent) {
		// ServeObserved has already validated kind, field count, scalar
		// lengths and report count, and removed the live session token.
		note := e.Notes
		if l.pkg.Retired && note == "" {
			note = legacyStageLabels[e.Fields["stage"]]
			if e.Kind == "download" && e.Fields["asset"] != "" {
				note = strings.TrimPrefix(e.Fields["asset"], "assets/")
			}
		}
		c.Reports = append(c.Reports, trapReport{Kind: e.Kind, Notes: note, Fields: e.Fields})
	})
	if result.code == 0 {
		result.code = 404
	}
	hit := matched.HitSummary()
	if !hit.Valid || hit.EntryOnly {
		result.send(w, r.Method)
		return true
	}
	now := time.Now().UTC()
	c.ID, c.Time, c.Session = uuid.NewString(), now.UnixMilli(), hit.SessionID
	c.Name, c.Version = l.pkg.Name, l.pkg.Bundle.Version
	c.Channel, c.Path = channel, safeTrail(route)
	// Static decoys such as the IMDS credentials path are public routes.
	for _, decoy := range l.routes {
		if route == decoy.Path {
			c.Path = route
			break
		}
	}
	c.CrossIP = hit.CrossIP
	c.Observed = slices.Clone(hit.ObservedIPs[:min(len(hit.ObservedIPs), 20)])
	l.issued.Lock()
	if entry, found := l.entries[c.Session]; found {
		c.Entry = &entry
	}
	l.issued.Unlock()
	d.decide(v, m, &c, trapResult{Reports: c.Reports})
	if c.Disposition == "banned" || c.Disposition == "covered" {
		result.Reset()
		result.code = 403
		result.headers.Set("Content-Type", "text/plain")
		result.WriteString("Forbidden")
	}
	c.Code, c.Size = result.code, result.Len()
	c.Media, _, _ = strings.Cut(result.headers.Get("Content-Type"), ";")
	if l.pkg.Builtin && utf8.Valid(result.Bytes()) && result.Len() <= maxReply {
		preview := matched.RedactedContent(result.String())
		c.Reply = &preview
	}
	e := contracts.Event{ID: c.ID, Time: now, Kind: "honeypot", Session: &contracts.HoneypotSession{ID: c.Session},
		Result: contracts.DetectionResult{Action: "isolated", Evidence: contracts.Evidence{Coverage: "decoy"}}}
	d.queue(isolatedVisit{e, &c})
	result.send(w, r.Method)
	return true
}
