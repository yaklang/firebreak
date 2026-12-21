package firetpl

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	DefaultMaxRequestPeek         = 256 << 10 // 256 KiB bounded request inspection prefix for streaming bodies
	MaxMultipartStreamPeek        = 6 << 20   // 6 MiB bounded stream window so trailing form fields after multi-MB images are scanned
	DefaultInteractiveRequestPeek = 64 << 10  // 64 KiB prefix for buffered interactive samples
	MaxBufferedRequestBody        = 2 << 20   // 2 MiB max when full buffering is explicitly needed
)

var (
	reqPeekPool = sync.Pool{
		New: func() any {
			return make([]byte, DefaultMaxRequestPeek+1)
		},
	}
	respPeekPool = sync.Pool{
		New: func() any {
			return make([]byte, DefaultResponseMaxBody+1)
		},
	}
)

type replayReadCloser struct {
	reader io.Reader
	closer io.Closer
}

func (r *replayReadCloser) Read(p []byte) (int, error) {
	return r.reader.Read(p)
}

func (r *replayReadCloser) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// PeekResult holds bounded inspection bytes without breaking streaming forwarding.
// When Streamed is true, r.Body / resp.Body was NOT rejected or fully buffered;
// instead it is seamlessly wrapped with io.MultiReader(bytes.NewReader(WirePeek), remainingBody)
// so upstream/client still receives the complete stream untouched.
type PeekResult struct {
	WirePeek      []byte // Raw wire bytes peeked from the start of the stream
	Decoded       []byte // Decompressed view (if gzip/deflate) bounded by maxPeek
	Streamed      bool   // True when the stream exceeds maxPeek (more bytes remain unread)
	DecodeError   bool   // True when Content-Encoding claimed gzip/deflate but prefix failed to decode
	ContentLength int64
}

func mediaTypeClean(contentType string) string {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct
}

func isNativeGRPCMediaType(ct string) bool {
	return ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+")
}

// IsNativeGRPCRequest identifies the HTTP/2 gRPC framing and status protocol.
func IsNativeGRPCRequest(req *http.Request) bool {
	return req != nil && isNativeGRPCMediaType(mediaTypeClean(req.Header.Get("Content-Type")))
}

func isGRPCMediaType(ct string) bool {
	return isNativeGRPCMediaType(ct) || ct == "application/grpc-web" ||
		ct == "application/grpc-web-text" || strings.HasPrefix(ct, "application/grpc-web+") ||
		strings.HasPrefix(ct, "application/grpc-web-text+")
}

// IsInteractiveStreamRequest reports whether req represents a long-lived
// duplex or incremental stream (gRPC, gRPC-Web, NDJSON, SSE, WebSocket) whose
// body must never block waiting for EOF or a full 256 KiB buffer.
func IsInteractiveStreamRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || req.Header.Get("Connect-Protocol-Version") != "" {
		return true
	}
	ct := mediaTypeClean(req.Header.Get("Content-Type"))
	return isGRPCMediaType(ct) ||
		ct == "application/x-ndjson" ||
		ct == "application/jsonl" ||
		ct == "application/stream+json" ||
		ct == "text/event-stream"
}

func peekStreamBody(
	orig io.ReadCloser,
	contentLength int64,
	contentEncoding string,
	maxPeek int,
	pool *sync.Pool,
	poolLimit int,
) (PeekResult, io.ReadCloser, error) {
	if orig == nil || orig == http.NoBody {
		return PeekResult{}, http.NoBody, nil
	}

	var (
		buf    []byte
		pooled bool
	)
	if contentLength > 0 && contentLength < int64(maxPeek) && contentLength <= 32<<10 {
		buf = make([]byte, int(contentLength)+1)
	} else if pool != nil && maxPeek <= poolLimit {
		buf = pool.Get().([]byte)[:maxPeek+1]
		pooled = true
	} else {
		buf = make([]byte, maxPeek+1)
	}

	n, err := io.ReadFull(orig, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		if pooled {
			pool.Put(buf[:cap(buf)])
		}
		return PeekResult{}, orig, err
	}

	streamed := n > maxPeek
	if streamed {
		wire := make([]byte, maxPeek)
		copy(wire, buf[:maxPeek])
		tail := make([]byte, n-maxPeek)
		copy(tail, buf[maxPeek:n])
		if pooled {
			pool.Put(buf[:cap(buf)])
		}
		restored := &replayReadCloser{
			reader: io.MultiReader(bytes.NewReader(wire), bytes.NewReader(tail), orig),
			closer: orig,
		}
		res := PeekResult{
			WirePeek:      wire,
			Streamed:      true,
			ContentLength: contentLength,
		}
		res.Decoded, res.DecodeError = decodeBoundedCopy(contentEncoding, wire, maxPeek)
		return res, restored, nil
	}

	wire := make([]byte, n)
	copy(wire, buf[:n])
	if pooled {
		pool.Put(buf[:cap(buf)])
	}
	_ = orig.Close()
	restored := io.NopCloser(bytes.NewReader(wire))
	res := PeekResult{
		WirePeek:      wire,
		Streamed:      false,
		ContentLength: contentLength,
	}
	res.Decoded, res.DecodeError = decodeBoundedCopy(contentEncoding, wire, maxPeek)
	return res, restored, nil
}

// PeekRequestBody reads up to maxPeek bytes from req.Body and restores req.Body
// transparently so huge streaming requests (e.g. multipart file uploads, chunked uploads)
// are never fully buffered into RAM and never falsely fail with 413 during inspection.
func PeekRequestBody(req *http.Request, maxPeek int) (PeekResult, error) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return PeekResult{}, nil
	}
	if maxPeek <= 0 {
		maxPeek = DefaultMaxRequestPeek
	}
	res, restored, err := peekStreamBody(req.Body, req.ContentLength, req.Header.Get("Content-Encoding"), maxPeek, &reqPeekPool, DefaultMaxRequestPeek)
	if err != nil {
		return PeekResult{}, err
	}
	req.Body = restored
	return res, nil
}

// ShouldSkipResponseBody determines whether a response is streaming (SSE / Upgrade / WebSocket / gRPC)
// or opaque binary media where response body sniffing should be skipped for zero-degradation pass-through.
func ShouldSkipResponseBody(resp *http.Response, filter *ContentTypeFilter) (skip bool, contentType string) {
	if resp == nil {
		return true, ""
	}
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified || resp.StatusCode == http.StatusSwitchingProtocols {
		return true, ""
	}
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return true, ""
	}
	if strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || strings.Contains(strings.ToLower(resp.Header.Get("Connection")), "upgrade") {
		return true, ""
	}
	ct := mediaTypeClean(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" ||
		isGRPCMediaType(ct) ||
		ct == "application/x-ndjson" ||
		ct == "application/jsonl" ||
		ct == "application/stream+json" ||
		strings.HasPrefix(ct, "multipart/x-mixed-replace") ||
		strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "font/") ||
		ct == "application/octet-stream" ||
		ct == "application/zip" ||
		ct == "application/pdf" ||
		ct == "application/wasm" {
		return true, ct
	}
	if filter != nil {
		if len(filter.Exclude) > 0 && matchesContentTypePatterns(ct, filter.Exclude) {
			return true, ct
		}
		if len(filter.Include) > 0 && !matchesContentTypePatterns(ct, filter.Include) {
			return true, ct
		}
	}
	return false, ct
}

func matchesContentTypePatterns(ct string, patterns []string) bool {
	if ct == "" {
		return false
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "/*") {
			if strings.HasPrefix(ct, strings.TrimSuffix(p, "*")) {
				return true
			}
			continue
		}
		if ct == p || strings.Contains(ct, p) {
			return true
		}
	}
	return false
}

// PeekResponseBody peeks up to maxPeek bytes of an inspectable origin response body
// and seamlessly restores resp.Body with io.MultiReader so streaming clients never stall.
func PeekResponseBody(resp *http.Response, maxPeek int) (PeekResult, error) {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return PeekResult{}, nil
	}
	if maxPeek <= 0 {
		maxPeek = DefaultResponseMaxBody
	}
	if maxPeek > MaxResponseInspectBody {
		maxPeek = MaxResponseInspectBody
	}
	res, restored, err := peekStreamBody(resp.Body, resp.ContentLength, resp.Header.Get("Content-Encoding"), maxPeek, &respPeekPool, DefaultResponseMaxBody)
	if err != nil {
		return PeekResult{}, err
	}
	resp.Body = restored
	return res, nil
}

func decodeBoundedCopy(encodingHeader string, wire []byte, limit int) ([]byte, bool) {
	if len(wire) == 0 {
		return nil, false
	}
	enc := strings.ToLower(strings.TrimSpace(encodingHeader))
	switch enc {
	case "", "identity":
		return wire, false
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			// When a streaming compressed payload is peeked, partial member tail might hit ErrUnexpectedEOF
			// only AFTER yielding decompressed prefix; failed header open means corrupt/partial header.
			return wire, true
		}
		defer gz.Close()
		out, err := io.ReadAll(io.LimitReader(gz, int64(limit)))
		if len(out) > 0 {
			return out, false
		}
		if err != nil {
			return wire, true
		}
		return out, false
	case "deflate", "zlib":
		zr, err := zlib.NewReader(bytes.NewReader(wire))
		if err == nil {
			out, rErr := io.ReadAll(io.LimitReader(zr, int64(limit)))
			_ = zr.Close()
			if len(out) > 0 || rErr == nil {
				return out, false
			}
		}
		fr := flate.NewReader(bytes.NewReader(wire))
		out, rErr := io.ReadAll(io.LimitReader(fr, int64(limit)))
		_ = fr.Close()
		if len(out) > 0 || rErr == nil {
			return out, false
		}
		return wire, true
	case "br":
		br := brotli.NewReader(bytes.NewReader(wire))
		out, err := io.ReadAll(io.LimitReader(br, int64(limit)))
		if len(out) > 0 {
			return out, false
		}
		if err != nil {
			return wire, true
		}
		return out, false
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(wire))
		if err != nil {
			return wire, true
		}
		defer zr.Close()
		out, rErr := io.ReadAll(io.LimitReader(zr, int64(limit)))
		if len(out) > 0 {
			return out, false
		}
		if rErr != nil {
			return wire, true
		}
		return out, false
	default:
		// Unknown encodings: fall back to raw wire bytes without erroring.
		return wire, false
	}
}

// ReplaceResponseBody safely swaps resp.Body with newBody while fixing Content-Length
// and clearing stale Content-Encoding / Transfer-Encoding headers.
func ReplaceResponseBody(resp *http.Response, statusCode int, newBody []byte, extraHeaders map[string]string, stripHeaders []string) {
	if resp == nil {
		return
	}
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	for _, h := range stripHeaders {
		if strings.TrimSpace(h) != "" {
			resp.Header.Del(h)
		}
	}
	for k, v := range extraHeaders {
		if strings.TrimSpace(k) != "" {
			resp.Header.Set(k, v)
		}
	}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Transfer-Encoding")
	if statusCode > 0 {
		resp.StatusCode = statusCode
		resp.Status = http.StatusText(statusCode)
	}
	resp.Body = io.NopCloser(bytes.NewReader(newBody))
	resp.ContentLength = int64(len(newBody))
	resp.Header.Set("Content-Length", itoa(len(newBody)))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
