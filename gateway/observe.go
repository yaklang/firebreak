package gateway

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"

	"github.com/yaklang/firebreak/engine"
)

// Capture only bytes actually forwarded. Never pre-read a live body or replace
// the client's response with an inspection result in observation mode.
type sample struct {
	io.ReadCloser
	mu           sync.Mutex
	data         []byte
	eof, partial bool
}

func (b *sample) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	keep := min(n, engine.ObservationBodyLimit-len(b.data))
	b.data = append(b.data, p[:keep]...)
	b.partial = b.partial || n > keep || err != nil && err != io.EOF
	b.eof = b.eof || err == io.EOF
	b.mu.Unlock()
	return n, err
}
func (b *sample) snapshot(length int64) (io.ReadCloser, bool) {
	if b == nil {
		return http.NoBody, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	short := !b.eof && length < 0 || length >= 0 && int64(len(b.data)) != length
	return io.NopCloser(bytes.NewReader(bytes.Clone(b.data))), b.partial || short
}

type exchange struct {
	req     *http.Request
	res     *http.Response
	in, out *sample
}
type exchangeKey struct{}

func start(r *http.Request) (*http.Request, *exchange) {
	x := &exchange{req: r.Clone(context.Background())}
	x.req.Body = nil
	r = r.WithContext(context.WithValue(r.Context(), exchangeKey{}, x))
	if r.Body != nil && r.Body != http.NoBody {
		x.in = &sample{ReadCloser: r.Body}
		r.Body = x.in
	}
	return r, x
}
func capture(res *http.Response) error {
	x, _ := res.Request.Context().Value(exchangeKey{}).(*exchange)
	if x == nil || res.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	x.res = &http.Response{StatusCode: res.StatusCode, Status: res.Status, Proto: res.Proto, Header: res.Header.Clone(), ContentLength: res.ContentLength}
	if res.Body != nil && res.Body != http.NoBody {
		x.out = &sample{ReadCloser: res.Body}
		res.Body = x.out
	}
	return nil
}
func (g *Gateway) inspect(x *exchange) {
	defer func() {
		<-g.slots
		if recover() != nil {
			g.failed.Add(1)
		}
	}()
	var a, b bool
	x.req.Body, a = x.in.snapshot(x.req.ContentLength)
	defer x.req.Body.Close()
	if x.res != nil {
		x.res.Body, b = x.out.snapshot(x.res.ContentLength)
		defer x.res.Body.Close()
	}
	if a || b {
		g.partial.Add(1)
	}
	if err := g.engine.ObserveExchange(x.req, x.res); err != nil {
		g.failed.Add(1)
	}
}
