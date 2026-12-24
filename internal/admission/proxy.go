package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	protection "github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/firetpl"
	"github.com/yaklang/firebreak/internal/netguard"
	"golang.org/x/net/http2"
)

func (r *record) transport(port int) (*http.Transport, error) {
	roots, e := x509.SystemCertPool()
	if e != nil {
		roots = x509.NewCertPool()
	}
	for _, path := range r.Certs[port] {
		if !filepath.IsAbs(path) {
			path = filepath.Join(r.Prefix, path)
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("网站证书无法解析")
		}
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, ServerName: r.Plan.Domain, RootCAs: roots},
		TLSHandshakeTimeout:   3 * time.Second,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		MaxConnsPerHost:       1024,
		ReadBufferSize:        32 << 10,
		WriteBufferSize:       32 << 10,
	}, nil
}

type originRoundTripper struct {
	tls bool
	h1  *http.Transport
	h2c *http2.Transport
}

func (o *originRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !o.tls && o.h2c != nil && req.ProtoMajor >= 2 && firetpl.IsNativeGRPCRequest(req) {
		return o.h2c.RoundTrip(req)
	}
	return o.h1.RoundTrip(req)
}

func isLongStreamGatewayRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return true
	}
	if firetpl.IsInteractiveStreamRequest(r) {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func writeGatewayOverload(w http.ResponseWriter, r *http.Request, msg string) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Retry-After", "1")
	if firetpl.IsNativeGRPCRequest(r) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "8")
		w.Header().Set("Grpc-Message", msg)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Error(w, msg, http.StatusTooManyRequests)
}

type reverseProxyBufferPool struct {
	pool sync.Pool
}

func (p *reverseProxyBufferPool) Get() []byte {
	if buf, ok := p.pool.Get().(*[]byte); ok && buf != nil {
		return *buf
	}
	b := make([]byte, 32<<10)
	return b
}

func (p *reverseProxyBufferPool) Put(b []byte) {
	if cap(b) >= 32<<10 {
		slice := b[:32<<10]
		p.pool.Put(&slice)
	}
}

var proxyBufferPool reverseProxyBufferPool

func safeInspectOriginResponse(domain string, response *http.Response, observe bool, engine *protection.Engine) (err error) {
	if engine == nil {
		return nil
	}
	defer func() {
		if rec := recover(); rec != nil {
			engine.RecordRecoveredPanic()
			slog.Error("gateway protection response inspector panic recovered; passing untouched origin response",
				"domain", domain, "panic", rec)
			err = nil
		}
	}()
	return engine.InspectResponse(response, observe)
}

func safeBeginObservationDetailed(domain string, engine *protection.Engine, request *http.Request, onResult func(protection.ObservationResult)) func() {
	if engine == nil {
		return func() {}
	}
	var finish func()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				engine.RecordRecoveredPanic()
				slog.Error("gateway shadow observation setup panic recovered",
					"domain", domain, "panic", rec)
				finish = func() {}
			}
		}()
		finish = engine.BeginObservationDetailed(request, onResult)
	}()
	if finish == nil {
		return func() {}
	}
	return func() {
		defer func() {
			if rec := recover(); rec != nil {
				engine.RecordRecoveredPanic()
				slog.Error("gateway shadow observation finish panic recovered",
					"domain", domain, "panic", rec)
			}
		}()
		finish()
	}
}

func safeServeProtection(domain string, engine *protection.Engine, w http.ResponseWriter, observed *trafficWriter, request *http.Request) (handled bool) {
	defer func() {
		if rec := recover(); rec != nil {
			engine.RecordRecoveredPanic()
			slog.Error("gateway protection panic recovered",
				"domain", domain, "path", request.URL.EscapedPath(), "panic", rec)
			if observed.status != 0 {
				handled = true
				return
			}
			if engine.OverloadMode() == protection.OverloadFailOpen {
				handled = false
				return
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			handled = true
		}
	}()
	return engine.Serve(w, request)
}

func (m *Manager) start(r *record) error {
	if r.Plan.Observation == "nginx-log" {
		return m.startLogObserver(r)
	}
	if r.server != nil {
		return nil
	}
	proxies := map[string]*httputil.ReverseProxy{}
	for _, entry := range r.Plan.Entries {
		if _, ok := proxies[entryKey(entry)]; ok {
			continue
		}
		transport, e := r.transport(entry.BackendPort)
		if e != nil {
			return e
		}
		target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(entry.BackendPort))}
		if entry.TLS {
			target.Scheme = "https"
		}
		current := entry
		rt := &originRoundTripper{
			tls: current.TLS,
			h1:  transport,
		}
		if !current.TLS {
			dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
			rt.h2c = &http2.Transport{
				AllowHTTP: true,
				DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
					return dialer.DialContext(ctx, network, addr)
				},
			}
		}
		proxy := &httputil.ReverseProxy{Transport: rt, BufferPool: &proxyBufferPool, FlushInterval: -1, Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			ip := pr.In.Header.Get("X-Firebreak-Real-IP")
			if net.ParseIP(ip) == nil {
				ip = "127.0.0.1"
			}
			// Restore the original forwarding headers after ReverseProxy strips them.
			// Nginx's preserved locations retain their original header policy.
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				pr.Out.Header.Del(name)
				for _, value := range pr.In.Header.Values(name) {
					pr.Out.Header.Add(name, value)
				}
			}
			pr.Out.Header.Del("X-Firebreak-Entry")
			pr.Out.Header.Del("X-Firebreak-Proto")
			pr.Out.Header.Set("X-Firebreak-Real-IP", ip)

			if m.opts.LocalWantsEntry != nil && m.opts.LocalWantsEntry(r.Plan.ID, pr.In.URL.Path) {
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
		}, ModifyResponse: func(response *http.Response) error {
			if location := response.Header.Get("Location"); location != "" {
				u, e := url.Parse(location)
				requestHost := response.Request.Host
				if host, _, err := net.SplitHostPort(requestHost); err == nil {
					requestHost = host
				}
				requestHost = strings.Trim(requestHost, "[]")
				if e == nil && normalized(u.Hostname()) == normalized(requestHost) && u.Port() == strconv.Itoa(current.BackendPort) {
					u.Host = requestHost
					if current.Port != 80 && !current.TLS || current.Port != 443 && current.TLS {
						u.Host = net.JoinHostPort(requestHost, strconv.Itoa(current.Port))
					} else if strings.Contains(requestHost, ":") {
						u.Host = "[" + requestHost + "]"
					}
					response.Header.Set("Location", u.String())
				}
			}
			observeResp := r.observe.Load()
			if err := safeInspectOriginResponse(r.Plan.Domain, response, observeResp, m.opts.Protection); err != nil {
				return err
			}
			if m.opts.LocalEntry != nil {
				m.opts.LocalEntry(r.Plan.ID, canonicalGatewayIP(response.Request.Header.Get("X-Firebreak-Real-IP")), response)
			}
			return nil
		}, ErrorHandler: func(w http.ResponseWriter, request *http.Request, _ error) {
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		}}
		proxies[entryKey(entry)] = proxy
	}
	var listener net.Listener
	for i, l := range r.reservations {
		if l.Addr().(*net.TCPAddr).Port == r.Plan.EdgePort {
			listener = l
			r.reservations = append(r.reservations[:i], r.reservations[i+1:]...)
			break
		}
	}
	var e error
	if listener == nil {
		listener, e = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Plan.EdgePort)))
		if e != nil {
			return fmt.Errorf("Edge 端口不可用：%w", e)
		}
	}
	r.listener = listener
	handler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		host := request.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if r.Plan.Scope == "domain" && normalized(host) != r.Plan.Domain {
			http.Error(w, "该域名未纳入此接入计划", http.StatusMisdirectedRequest)
			return
		}
		proxy := proxies[request.Header.Get("X-Firebreak-Entry")]
		if proxy == nil {
			http.Error(w, "入口不属于当前接入计划", http.StatusMisdirectedRequest)
			return
		}
		if request.URL.Path == "/.firebreak/"+r.Plan.ID+"/probe" {
			w.Header().Set("X-Firebreak-Plan", r.Plan.ID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		r.requests.Add(1)

		observe := r.observe.Load()
		clientIP := canonicalGatewayIP(request.Header.Get("X-Firebreak-Real-IP"))
		if clientIP == "" {
			http.Error(w, "missing client address", http.StatusBadRequest)
			return
		}
		if m.opts.LocalAccess != nil {
			m.opts.LocalAccess(r.Plan.Domain, clientIP)
		}
		request.Header.Set("X-Firebreak-Real-IP", clientIP)
		// Strip unauthorized HTTP/1.1 Chunked Trailers on non-gRPC traffic to close Trailer-based WAF smuggling blind spots.
		if !firetpl.IsNativeGRPCRequest(request) {
			request.Header.Del("Trailer")
			request.Trailer = nil
		}

		adm := m.admissionGuard()
		admitNow := time.Now().UTC()
		var releaseStream func()
		var tunnelGuard *netguard.Guard
		if !observe {
			releaseReq, admitted := adm.TryAcquireRequest(clientIP, admitNow)
			if !admitted {
				writeGatewayOverload(w, request, "too many concurrent requests")
				return
			}
			defer releaseReq()
			if isLongStreamGatewayRequest(request) {
				var okStream bool
				releaseStream, okStream = adm.TryAcquireStream(clientIP, admitNow)
				if !okStream {
					writeGatewayOverload(w, request, "too many concurrent streams")
					return
				}
			}
			tunnelGuard = adm
		}

		observed := &trafficWriter{ResponseWriter: w, guard: tunnelGuard, releaseStream: releaseStream}
		w = observed
		defer func() {
			if observed.releaseStream != nil {
				observed.releaseStream()
				observed.releaseStream = nil
			}
			if rec := recover(); rec != nil {
				// Preserve net/http's sentinel panic used by ReverseProxy to
				// abort a broken client stream cleanly.
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				m.opts.Protection.RecordRecoveredPanic()
				slog.Error("gateway request panic recovered",
					"domain", r.Plan.Domain, "path", request.URL.EscapedPath(),
					"panic", rec, "stack", string(debug.Stack()))
				if observed.status == 0 {
					http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				}
			}

			if observed.blocked {
				r.blocked.Add(1)
			}
		}()
		localAllow := false
		if m.opts.LocalIPPolicy != nil {
			deny, allow := m.opts.LocalIPPolicy(r.Plan.Domain, clientIP)
			if deny {
				observed.blocked = true
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}
			localAllow = allow
		}
		if m.opts.LocalDecoy != nil && m.opts.LocalDecoy(r.Plan.ID, clientIP, w, request) {
			return
		}

		engine := m.opts.Protection
		rc := &protection.RequestContext{
			Host: r.Plan.Domain, ClientIP: clientIP, StartedAt: admitNow,
			Whitelisted: localAllow, ExpectResponseHook: !observe, ProtectionMode: "enforce",
		}
		if observe {
			rc.ProtectionMode = "observe"
		}
		request = request.WithContext(protection.AttachRequestContext(request.Context(), rc))
		if !localAllow {
			if observe {
				finish := safeBeginObservationDetailed(r.Plan.Domain, engine, request, nil)
				defer finish()
			} else {
				defer engine.FlushPendingEvidence(rc)
				defer protection.ReleaseRequestBodyBudget(request)
				if safeServeProtection(r.Plan.Domain, engine, w, observed, request) {
					observed.blocked = true
					return
				}
			}
		}
		proxy.ServeHTTP(w, request)
	})
	h2s := &http2.Server{
		MaxConcurrentStreams:         128,
		MaxReadFrameSize:             64 << 10,
		IdleTimeout:                  75 * time.Second,
		MaxUploadBufferPerConnection: 1 << 20,
		MaxUploadBufferPerStream:     256 << 10,
	}
	r.server = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0,
		IdleTimeout:       75 * time.Second,
		MaxHeaderBytes:    256 << 10,
		Handler:           netguard.H2CHandler(handler, h2s),
	}
	server := r.server
	domain := r.Plan.Domain
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				m.opts.Protection.RecordRecoveredPanic()
				slog.Error("gateway HTTP server panic recovered", "domain", domain, "panic", rec, "stack", string(debug.Stack()))
			}
		}()
		if err := server.Serve(newAntiSmugglingListener(listener)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("gateway HTTP server exited", "domain", domain, "error", err)
		}
	}()
	return nil
}
func (m *Manager) stop(r *record) {
	if r.logSocket != nil {
		_ = r.logSocket.Close()
		r.logSocket = nil
	}
	if r.server != nil {
		_ = r.server.Close()
		r.server = nil
	}
	if r.listener != nil {
		_ = r.listener.Close()
		r.listener = nil
	}
	for _, l := range r.reservations {
		_ = l.Close()
	}
	r.reservations = nil
}
func (m *Manager) verify(ctx context.Context, r *record) error {
	if r.Plan.Observation == "nginx-log" {
		return m.verifyLogObserver(ctx, r)
	}
	deadline := time.Now().Add(6 * time.Second)
	var last error
	confirmed := 0
	for time.Now().Before(deadline) {
		last = nil
		for _, entry := range r.Plan.Entries {
			transport, e := r.transport(entry.BackendPort)
			if e != nil {
				return e
			}
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			scheme := "http"
			if entry.TLS {
				scheme = "https"
			}
			address := entry.Address
			if address == "" || address == "*" || address == "0.0.0.0" {
				address = "127.0.0.1"
			}
			if address == "::" {
				address = "::1"
			}
			// Verify original content through its preserved listener, then prove the
			// live public virtual host actually reaches this Edge (not old workers).
			for _, probe := range []struct {
				port          int
				address, path string
				receipt       bool
			}{{entry.BackendPort, "127.0.0.1", "/", false}, {entry.Port, address, "/.firebreak/" + r.Plan.ID + "/probe", true}} {
				req, e := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(probe.address, strconv.Itoa(probe.port))+probe.path, nil)
				if e != nil {
					return e
				}
				req.Host = r.Plan.Domain
				if entry.Port != 80 && entry.Port != 443 {
					req.Host = net.JoinHostPort(r.Plan.Domain, strconv.Itoa(entry.Port))
				}
				probeClient := client
				var h3rt *http3.Transport
				if probe.receipt && entry.Transport == "udp" {
					h3rt = &http3.Transport{TLSClientConfig: transport.TLSClientConfig.Clone()}
					probeClient = &http.Client{Transport: h3rt, Timeout: 2 * time.Second, CheckRedirect: client.CheckRedirect}
				}
				response, e := probeClient.Do(req)
				if e == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
					_ = response.Body.Close()
					if probe.receipt {
						if response.StatusCode != 204 || response.Header.Get("X-Firebreak-Plan") != r.Plan.ID {
							e = errors.New("新 Nginx worker 尚未接入 Edge")
						}
					} else if response.StatusCode >= 500 {
						e = fmt.Errorf("原网站返回 HTTP %d", response.StatusCode)
					}
				}
				if h3rt != nil {
					_ = h3rt.Close()
				}
				if e != nil {
					last = fmt.Errorf("%s://%s:%d：%w", scheme, r.Plan.Domain, entry.Port, e)
					break
				}
			}
			transport.CloseIdleConnections()
			if last != nil {
				break
			}
		}
		if last == nil {
			confirmed++
			if confirmed >= 3 {
				return nil
			}
		} else {
			confirmed = 0
		}
		timer := time.NewTimer(150 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if last == nil {
		return errors.New("入口稳定性验证尚未完成")
	}
	return last
}

func (m *Manager) reserveOrigins(r *record) error {
	if r.Plan.Observation == "nginx-log" {
		return nil
	}
	reserved := map[int]bool{}
	for _, l := range r.reservations {
		reserved[l.Addr().(*net.TCPAddr).Port] = true
	}
	for _, entry := range r.Plan.Entries {
		if !reserved[entry.BackendPort] {
			l, e := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(entry.BackendPort)))
			if e != nil {
				return fmt.Errorf("原网站本机端口已被占用，请重新生成：%w", e)
			}
			r.reservations = append(r.reservations, l)
			reserved[entry.BackendPort] = true
		}
	}
	return nil
}
func (m *Manager) verifyOriginal(ctx context.Context, r *record) error {
	deadline := time.Now().Add(6 * time.Second)
	var last error
	confirmed := 0
	for time.Now().Before(deadline) {
		last = nil
		for _, entry := range r.Plan.Entries {
			transport, e := r.transport(entry.BackendPort)
			if e != nil {
				return e
			}
			client := http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			scheme := "http"
			if entry.TLS {
				scheme = "https"
			}
			address := entry.Address
			if address == "" || address == "*" || address == "0.0.0.0" {
				address = "127.0.0.1"
			}
			if address == "::" {
				address = "::1"
			}
			request, e := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(address, strconv.Itoa(entry.Port))+"/.firebreak/"+r.Plan.ID+"/probe", nil)
			if e != nil {
				return e
			}
			request.Host = r.Plan.Domain
			probeClient := client
			var h3rt *http3.Transport
			if entry.Transport == "udp" {
				h3rt = &http3.Transport{TLSClientConfig: transport.TLSClientConfig.Clone()}
				probeClient = http.Client{Transport: h3rt, Timeout: 2 * time.Second, CheckRedirect: client.CheckRedirect}
			}
			response, e := probeClient.Do(request)
			if e == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				_ = response.Body.Close()
				if response.Header.Get("X-Firebreak-Plan") == r.Plan.ID || response.StatusCode >= 500 {
					e = errors.New("原网站 worker 尚未完成恢复")
				}
			}
			if h3rt != nil {
				_ = h3rt.Close()
			}
			transport.CloseIdleConnections()
			if e != nil {
				last = e
				break
			}
		}
		if last == nil {
			confirmed++
			if confirmed >= 3 {
				return nil
			}
		} else {
			confirmed = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if last == nil {
		return errors.New("原网站恢复稳定性验证尚未完成")
	}
	return last
}

type antiSmugglingListener struct {
	net.Listener
}

func newAntiSmugglingListener(ln net.Listener) net.Listener {
	if ln == nil {
		return nil
	}
	return &antiSmugglingListener{Listener: ln}
}

func (l *antiSmugglingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &antiSmugglingConn{Conn: c}, nil
}

type antiSmugglingConn struct {
	net.Conn
	mu        sync.Mutex
	inspected bool
	pending   []byte
}

func (c *antiSmugglingConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		c.mu.Unlock()
		return n, nil
	}
	if c.inspected {
		c.mu.Unlock()
		return c.Conn.Read(b)
	}

	// Buffer initial wire header block (up to 32 KiB) before net/http normalizes/strips CL+TE headers.
	var buf [4096]byte
	acc := make([]byte, 0, 4096)
	for len(acc) < 32<<10 {
		n, err := c.Conn.Read(buf[:])
		if n > 0 {
			acc = append(acc, buf[:n]...)
			// Pass HTTP/2 cleartext (h2c) preface immediately without HTTP/1.1 header scanning.
			if len(acc) >= 6 && bytes.HasPrefix(acc, []byte("PRI * ")) {
				break
			}
			if hdrEnd := findWireHeaderBlockEnd(acc); hdrEnd >= 0 {
				if hasRawHTTP1SmugglingHeader(acc[:hdrEnd]) {
					_, _ = c.Conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 27\r\n\r\nHTTP framing anomaly denied"))
					_ = c.Conn.Close()
					c.inspected = true
					c.mu.Unlock()
					return 0, io.EOF
				}
				break
			}
		}
		if err != nil {
			c.inspected = true
			if len(acc) == 0 {
				c.mu.Unlock()
				return 0, err
			}
			nCopy := copy(b, acc)
			if nCopy < len(acc) {
				c.pending = acc[nCopy:]
			}
			c.mu.Unlock()
			return nCopy, nil
		}
	}
	c.inspected = true
	nCopy := copy(b, acc)
	if nCopy < len(acc) {
		c.pending = acc[nCopy:]
	}
	c.mu.Unlock()
	return nCopy, nil
}

func findWireHeaderBlockEnd(b []byte) int {
	if idx := bytes.Index(b, []byte("\r\n\r\n")); idx >= 0 {
		return idx
	}
	return bytes.Index(b, []byte("\n\n"))
}

// hasRawHTTP1SmugglingHeader enforces strict RFC 9112 §6.3 wire-level HTTP/1.1 framing:
// rejects CL+TE coexistence, conflicting duplicate CL-CL headers, whitespace before framing
// header colons ("Transfer-Encoding :"), and obfuscated Transfer-Encoding tokens ("xchunked").
func hasRawHTTP1SmugglingHeader(hdrBlock []byte) bool {
	lines := bytes.Split(hdrBlock, []byte("\n"))
	if len(lines) <= 1 {
		return false
	}
	hasCL := false
	firstCL := ""
	hasTE := false
	teCount := 0
	for _, rawLine := range lines[1:] {
		line := bytes.TrimSuffix(rawLine, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		// Reject obs-fold continuation on framing headers
		if line[0] == ' ' || line[0] == '\t' {
			lowerFold := strings.ToLower(string(line))
			if strings.Contains(lowerFold, "chunked") {
				return true
			}
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		rawKey := string(line[:colon])
		trimmedKey := strings.ToLower(strings.TrimSpace(rawKey))
		hasTrailingKeyWS := rawKey != strings.TrimRight(rawKey, " \t")
		val := strings.TrimSpace(string(line[colon+1:]))

		switch trimmedKey {
		case "content-length":
			if hasTrailingKeyWS {
				return true
			}
			if hasCL && val != firstCL {
				return true
			}
			hasCL = true
			firstCL = val
		case "transfer-encoding":
			if hasTrailingKeyWS {
				return true
			}
			hasTE = true
			teCount++
			if teCount > 1 {
				return true
			}
			lv := strings.ToLower(val)
			if lv != "chunked" && lv != "identity" {
				return true
			}
		}
	}
	return hasCL && hasTE
}

func canonicalGatewayIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return addr.WithZone("").Unmap().String()
}
