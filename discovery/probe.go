package discovery

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func probeListeners(ctx context.Context, r *Report, opts Options) {
	local := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip != nil {
				local[ip.String()] = true
			}
		}
	}
	limit := len(r.Listeners)
	if limit > opts.MaxProbes {
		limit = opts.MaxProbes
		r.Findings = append(r.Findings, Finding{Code: "probe_limit", Severity: "warning", Message: "Local HTTP probe limit reached; remaining listeners were not probed."})
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				listener := &r.Listeners[index]
				ip := net.ParseIP(listener.Address)
				if ip == nil || !(ip.IsLoopback() || ip.IsUnspecified() || local[ip.String()]) {
					continue
				}
				address := ip.String()
				if ip.IsUnspecified() {
					if ip.To4() != nil {
						address = "127.0.0.1"
					} else {
						address = "::1"
					}
				}
				preferTLS := listener.Port == 443 || listener.Port == 8443
				host := ""
				for _, site := range r.Sites {
					for _, binding := range site.Bindings {
						if binding.Transport != "udp" && binding.Port == listener.Port && bindingMatchesAddress(binding, listener.Address) {
							preferTLS = binding.TLS
							for _, name := range site.Names {
								if !strings.ContainsAny(name, "~*$ /\\\r\n") && name != "_" && name != "" {
									host = name
									break
								}
							}
						}
					}
				}
				listener.Probe = probeHTTP(ctx, net.JoinHostPort(address, strconv.Itoa(listener.Port)), host, preferTLS, opts.ProbeTimeout)
			}
		}()
	}
	for i := 0; i < limit; i++ {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		r.Findings = append(r.Findings, Finding{Code: "probe_timeout", Severity: "warning", Message: "Discovery deadline reached during HTTP probing."})
	}
	for _, listener := range r.Listeners {
		if listener.Probe.State != "http" || representedListener(r.Sites, listener, local) {
			continue
		}
		site := newSite("direct", "", Source{File: "runtime", Line: 0})
		site.ID = stableID("listener", listener.Address, strconv.Itoa(listener.Port), strconv.Itoa(int(listener.PID)))
		site.Kind = "service"
		site.Runtime = "listener_observed"
		site.ObservedPIDs = []int32{listener.PID}
		for _, server := range r.Servers {
			for _, p := range server.Processes {
				if p.PID == listener.PID && p.PID > 0 {
					site.ServerID = server.ID
					if server.Engine != "unknown" {
						site.Engine = server.Engine
					}
					break
				}
			}
			if site.ServerID != "" {
				break
			}
		}
		site.Bindings = []Binding{{Address: listener.Address, Transport: "tcp", Port: listener.Port, TLS: listener.Probe.Scheme == "https", Source: Source{File: "runtime"}}}
		r.Sites = append(r.Sites, site)
	}
}

func probeHTTP(parent context.Context, address, host string, preferTLS bool, timeout time.Duration) Probe {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	schemes := []string{"http", "https"}
	if preferTLS {
		schemes = []string{"https", "http"}
	}
	for _, scheme := range schemes {
		transport := &http.Transport{
			Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
			// Discovery only: accept a local server's certificate without claiming
			// trust. No cookies/credentials are sent, TLSVerified stays false.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			},
		}
		client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
		authority := host
		if authority == "" {
			authority = address
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, scheme+"://"+authority+"/", nil)
		if err != nil {
			transport.CloseIdleConnections()
			continue
		}
		req.Header.Set("User-Agent", "FireBreak-Local-Discovery/1")
		response, err := client.Do(req)
		if err == nil {
			response.Body.Close()
			transport.CloseIdleConnections()
			server := response.Header.Get("Server")
			if len(server) > 256 {
				server = server[:256]
			}
			return Probe{State: "http", Scheme: scheme, StatusCode: response.StatusCode, Server: server}
		}
		transport.CloseIdleConnections()
	}
	return Probe{State: "not_confirmed"}
}

func representedListener(sites []Site, listener Listener, local map[string]bool) bool {
	for _, site := range sites {
		for _, b := range site.Bindings {
			if b.Transport != "udp" && b.Port == listener.Port && bindingMatchesAddress(b, listener.Address) && site.Runtime == "listener_observed" {
				for _, pid := range site.ObservedPIDs {
					if pid == listener.PID {
						return true
					}
				}
			}
		}
		for _, route := range site.Routes {
			for _, target := range append([]string{route.Target}, route.Endpoints...) {
				if !strings.Contains(target, "://") {
					target = "http://" + target
				}
				u, err := url.Parse(target)
				if err != nil {
					continue
				}
				port := u.Port()
				if port == "" {
					if u.Scheme == "https" {
						port = "443"
					} else {
						port = "80"
					}
				}
				if port != strconv.Itoa(listener.Port) {
					continue
				}
				host := u.Hostname()
				if host == "localhost" {
					host = "127.0.0.1"
				}
				ip := net.ParseIP(host)
				if ip == nil || (!ip.IsLoopback() && !local[ip.String()]) {
					continue
				}
				if sameBindingAddress(host, listener.Address) {
					return true
				}
			}
		}
	}
	return false
}
