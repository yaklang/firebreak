package edge

import (
	"net"
	"net/http"
	"net/netip"
)

// localProxy is opt-in for a dedicated loopback listener behind one local
// reverse proxy. Never use the client-supplied forwarding chain as an identity.
func localProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !local(r.RemoteAddr) {
			http.Error(w, "Local proxy required", http.StatusForbidden)
			return
		}
		header := r.Header.Values("X-Real-IP")
		ip, err := netip.ParseAddr(r.Header.Get("X-Real-IP"))
		if len(header) != 1 || err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			http.Error(w, "Invalid client address", http.StatusBadRequest)
			return
		}
		_, port, _ := net.SplitHostPort(r.RemoteAddr)
		r.RemoteAddr = net.JoinHostPort(ip.Unmap().String(), port)
		for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto"} {
			r.Header.Del(h)
		}
		next.ServeHTTP(w, r)
	})
}
