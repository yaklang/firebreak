package netguard

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// H2CHandler supports prior-knowledge h2c and bodyless HTTP/1 upgrades.
// The upgrade handshake must not read a request body outside admission.
func H2CHandler(next http.Handler, server *http2.Server) http.Handler {
	upgrade := h2c.NewHandler(next, server)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PRI" && r.Proto == "HTTP/2.0" && r.URL.Path == "*" && len(r.Header) == 0 {
			serveH2CPreface(w, r, next, server)
			return
		}
		if r.Body != nil && r.Body != http.NoBody &&
			httpguts.HeaderValuesContainsToken(r.Header.Values("Upgrade"), "h2c") &&
			httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "HTTP2-Settings") {
			w.Header().Set("Connection", "close")
			http.Error(w, "h2c upgrade requires an empty request body", http.StatusBadRequest)
			return
		}
		upgrade.ServeHTTP(w, r)
	})
}

func serveH2CPreface(w http.ResponseWriter, r *http.Request, next http.Handler, server *http2.Server) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	const suffix = "SM\r\n\r\n"
	var buf [len(suffix)]byte
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	if _, err := io.ReadFull(rw.Reader, buf[:]); err != nil || string(buf[:]) != suffix {
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	if rw.Reader.Buffered() > 0 {
		conn = &bufferedH2CConn{Conn: conn, reader: rw.Reader}
	}
	base, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	server.ServeConn(conn, &http2.ServeConnOpts{
		Context:          r.Context(),
		BaseConfig:       base,
		Handler:          next,
		SawClientPreface: true,
	})
}

type bufferedH2CConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedH2CConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}
