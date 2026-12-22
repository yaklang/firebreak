package engine

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

// MaxSecVecDecompressedBytes caps Edge HTTP body decompression (gzip / deflate / br / chunked)
// at 128 KiB per request, providing deterministic Zip-Bomb and Brotli-Bomb immunity.
const MaxSecVecDecompressedBytes = 128 << 10

var (
	secvecGzipPool = sync.Pool{
		New: func() any { return new(gzip.Reader) },
	}
	secvecBrotliPool = sync.Pool{
		New: func() any { return brotli.NewReader(bytes.NewReader(nil)) },
	}
)

func lookupRequestHeaderCI(r *http.Request, sample p.Sample, name string) string {
	for k, vals := range sample.Headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return strings.Join(vals, ", ")
		}
	}
	if r != nil {
		if vals := r.Header.Values(name); len(vals) > 0 {
			return strings.Join(vals, ", ")
		}
	}
	return ""
}

// prepareInspectionBodyForSecVec unframes Transfer-Encoding: chunked, decompresses
// Content-Encoding: br (Brotli) / gzip / deflate under a hard 128 KiB bomb cap, and
// normalizes UTF-16LE/BE & UTF-7 charset evasion payloads. Fast-exits in O(1) on plain HTTP.
func prepareInspectionBodyForSecVec(r *http.Request, sample p.Sample, rawBody []byte) (out []byte, decompressed, bombTruncated bool) {
	if len(rawBody) == 0 {
		return rawBody, false, false
	}
	cur := rawBody
	te := lookupRequestHeaderCI(r, sample, "Transfer-Encoding")
	if te != "" && strings.Contains(strings.ToLower(te), "chunked") {
		if unchunked, trunc, ok := unchunkBodyBoundedEdge(cur, MaxSecVecDecompressedBytes); ok {
			cur = unchunked
			decompressed = true
			if trunc {
				bombTruncated = true
			}
		}
	}

	ce := strings.TrimSpace(lookupRequestHeaderCI(r, sample, "Content-Encoding"))
	hasGzipMagic := len(cur) >= 3 && cur[0] == 0x1f && cur[1] == 0x8b && cur[2] == 0x08
	if ce != "" || hasGzipMagic {
		if dec, trunc, ok := decompressContentEncodingBoundedEdge(cur, ce, MaxSecVecDecompressedBytes); ok {
			cur = dec
			decompressed = true
			if trunc {
				bombTruncated = true
			}
		}
	}

	ct := strings.ToLower(sample.ContentType())
	if ct == "" && r != nil {
		ct = strings.ToLower(r.Header.Get("Content-Type"))
	}
	if len(cur) >= 4 && !strings.Contains(ct, "grpc") && !strings.Contains(ct, "protobuf") {
		if norm, changed := normalizeCharsetEvasionEdge(cur, ct, MaxSecVecDecompressedBytes); changed {
			cur = norm
			decompressed = true
		}
	}
	return cur, decompressed, bombTruncated
}

func unchunkBodyBoundedEdge(raw []byte, maxBytes int) (out []byte, truncated, ok bool) {
	rem := raw
	for len(rem) > 0 && (rem[0] == '\r' || rem[0] == '\n' || rem[0] == ' ' || rem[0] == '\t') {
		rem = rem[1:]
	}
	chunks := 0
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line = rem
			rem = nil
		} else {
			line = rem[:nl]
			rem = rem[nl+1:]
		}
		line = bytes.TrimRight(line, "\r")
		if semi := bytes.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || len(line) > 8 {
			break
		}
		size, err := strconv.ParseUint(string(line), 16, 32)
		if err != nil {
			break
		}
		chunks++
		if size == 0 {
			return out, truncated, true
		}
		chunkLen := int(size)
		avail := min(chunkLen, len(rem))
		if len(out)+avail > maxBytes {
			take := max(0, maxBytes-len(out))
			out = append(out, rem[:take]...)
			return out, true, true
		}
		out = append(out, rem[:avail]...)
		if avail < chunkLen {
			break
		}
		rem = rem[chunkLen:]
		if len(rem) > 0 && rem[0] == '\r' {
			rem = rem[1:]
		}
		if len(rem) > 0 && rem[0] == '\n' {
			rem = rem[1:]
		}
	}
	return out, truncated, chunks > 0
}

func decompressContentEncodingBoundedEdge(raw []byte, ce string, maxBytes int) (out []byte, truncated, ok bool) {
	var codecs []string
	if ce != "" {
		parts := strings.Split(strings.ToLower(ce), ",")
		// RFC 9110: Content-Encoding lists encodings in the order applied; decode in reverse order (max 2 layers).
		for i := len(parts) - 1; i >= 0 && len(codecs) < 2; i-- {
			c := strings.TrimSpace(parts[i])
			if c == "" || c == "identity" {
				continue
			}
			codecs = append(codecs, c)
		}
	}
	if len(codecs) == 0 && len(raw) >= 3 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08 {
		codecs = []string{"gzip"}
	}
	cur := raw
	anyOK := false
	for _, codec := range codecs {
		var dec []byte
		var trunc, stepOK bool
		switch codec {
		case "br", "brotli":
			dec, trunc, stepOK = readBrotliBoundedEdge(cur, maxBytes)
		case "gzip", "x-gzip":
			dec, trunc, stepOK = readGzipBoundedEdge(cur, maxBytes)
		case "deflate":
			dec, trunc, stepOK = readDeflateBoundedEdge(cur, maxBytes)
		}
		if !stepOK {
			break
		}
		cur = dec
		anyOK = true
		if trunc {
			truncated = true
			break
		}
	}
	if !anyOK {
		return raw, false, false
	}
	return cur, truncated, true
}

func readBrotliBoundedEdge(raw []byte, maxBytes int) ([]byte, bool, bool) {
	br := secvecBrotliPool.Get().(*brotli.Reader)
	defer secvecBrotliPool.Put(br)
	if err := br.Reset(bytes.NewReader(raw)); err != nil {
		return nil, false, false
	}
	return readStreamBoundedEdge(br, maxBytes)
}

func readGzipBoundedEdge(raw []byte, maxBytes int) ([]byte, bool, bool) {
	zr := secvecGzipPool.Get().(*gzip.Reader)
	defer secvecGzipPool.Put(zr)
	if err := zr.Reset(bytes.NewReader(raw)); err != nil {
		return nil, false, false
	}
	zr.Multistream(false)
	out, trunc, ok := readStreamBoundedEdge(zr, maxBytes)
	_ = zr.Close()
	return out, trunc, ok
}

func readDeflateBoundedEdge(raw []byte, maxBytes int) ([]byte, bool, bool) {
	if len(raw) >= 2 && (raw[0]&0x0f) == 8 && ((int(raw[0])<<8)|int(raw[1]))%31 == 0 {
		if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			out, trunc, ok := readStreamBoundedEdge(zr, maxBytes)
			_ = zr.Close()
			if ok {
				return out, trunc, true
			}
		}
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	out, trunc, ok := readStreamBoundedEdge(fr, maxBytes)
	_ = fr.Close()
	return out, trunc, ok
}

func readStreamBoundedEdge(r io.Reader, maxBytes int) (out []byte, truncated, ok bool) {
	limit := maxBytes + 1
	var buf [4096]byte
	for len(out) < limit {
		want := min(len(buf), limit-len(out))
		n, err := r.Read(buf[:want])
		if n > 0 {
			if out == nil {
				out = make([]byte, 0, min(limit, max(n*2, 512)))
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF || len(out) > 0 {
				break
			}
			return nil, false, false
		}
	}
	if len(out) == 0 {
		return nil, false, false
	}
	if len(out) > maxBytes {
		return out[:maxBytes], true, true
	}
	return out, false, true
}

func normalizeCharsetEvasionEdge(body []byte, ct string, maxBytes int) ([]byte, bool) {
	mode := 0
	if len(body) >= 2 {
		if body[0] == 0xff && body[1] == 0xfe {
			mode = 1
		} else if body[0] == 0xfe && body[1] == 0xff {
			mode = 2
		}
	}
	if mode == 0 {
		if strings.Contains(ct, "utf-16be") {
			mode = 2
		} else if strings.Contains(ct, "utf-16") {
			mode = 1
		} else if body[0] == 0 || body[1] == 0 {
			sampleN := min(len(body), 64) / 2
			if sampleN >= 3 {
				eZero, oZero := 0, 0
				for i := 0; i < sampleN; i++ {
					e, o := body[2*i], body[2*i+1]
					if e == 0 && o >= 0x20 && o <= 0x7e {
						eZero++
					} else if o == 0 && e >= 0x20 && e <= 0x7e {
						oZero++
					}
				}
				if oZero*10 >= sampleN*6 && eZero == 0 {
					mode = 1
				} else if eZero*10 >= sampleN*6 && oZero == 0 {
					mode = 2
				}
			}
		}
	}
	if mode != 0 {
		b := body
		if len(b) >= 2 && ((b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff)) {
			b = b[2:]
		}
		pairs := min(len(b)/2, maxBytes)
		out := make([]byte, 0, pairs)
		var rBuf [4]byte
		bigEnd := mode == 2
		for i := 0; i < pairs && len(out) < maxBytes; i++ {
			var u uint16
			if bigEnd {
				u = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			} else {
				u = uint16(b[2*i]) | uint16(b[2*i+1])<<8
			}
			r := rune(u)
			if utf16.IsSurrogate(r) && i+1 < pairs {
				var u2 uint16
				if bigEnd {
					u2 = uint16(b[2*(i+1)])<<8 | uint16(b[2*(i+1)+1])
				} else {
					u2 = uint16(b[2*(i+1)]) | uint16(b[2*(i+1)+1])<<8
				}
				if dec := utf16.DecodeRune(r, rune(u2)); dec != utf8.RuneError {
					r = dec
					i++
				}
			}
			if r < 0x80 {
				out = append(out, byte(r))
			} else {
				n := utf8.EncodeRune(rBuf[:], r)
				if len(out)+n > maxBytes {
					break
				}
				out = append(out, rBuf[:n]...)
			}
		}
		return out, true
	}

	if strings.Contains(ct, "utf-7") || bytes.Contains(body[:min(len(body), 4096)], []byte("+AD")) || bytes.Contains(body[:min(len(body), 4096)], []byte("+AC")) {
		return decodeUTF7Edge(body, maxBytes)
	}
	return body, false
}

func decodeUTF7Edge(b []byte, maxBytes int) ([]byte, bool) {
	limit := min(len(b), maxBytes*2)
	out := make([]byte, 0, min(len(b), maxBytes))
	changed := false
	var rBuf [4]byte
	for i := 0; i < limit && len(out) < maxBytes; {
		if b[i] != '+' {
			out = append(out, b[i])
			i++
			continue
		}
		if i+1 < limit && b[i+1] == '-' {
			out = append(out, '+')
			i += 2
			changed = true
			continue
		}
		start := i + 1
		j := start
		for j < limit && ((b[j] >= 'A' && b[j] <= 'Z') || (b[j] >= 'a' && b[j] <= 'z') || (b[j] >= '0' && b[j] <= '9') || b[j] == '+' || b[j] == '/') {
			j++
		}
		span := b[start:j]
		if len(span) < 2 {
			out = append(out, '+')
			i++
			continue
		}
		padLen := (4 - (len(span) % 4)) % 4
		padded := make([]byte, len(span)+padLen)
		copy(padded, span)
		for p := len(span); p < len(padded); p++ {
			padded[p] = '='
		}
		raw16 := make([]byte, base64.StdEncoding.DecodedLen(len(padded)))
		nDec, err := base64.StdEncoding.Decode(raw16, padded)
		if err != nil || nDec < 2 {
			out = append(out, '+')
			i++
			continue
		}
		pairs := nDec / 2
		for k := 0; k < pairs && len(out) < maxBytes; k++ {
			u := uint16(raw16[2*k])<<8 | uint16(raw16[2*k+1])
			r := rune(u)
			if utf16.IsSurrogate(r) && k+1 < pairs {
				u2 := uint16(raw16[2*(k+1)])<<8 | uint16(raw16[2*(k+1)+1])
				if dec := utf16.DecodeRune(r, rune(u2)); dec != utf8.RuneError {
					r = dec
					k++
				}
			}
			if r < 0x80 {
				out = append(out, byte(r))
			} else {
				nr := utf8.EncodeRune(rBuf[:], r)
				if len(out)+nr > maxBytes {
					break
				}
				out = append(out, rBuf[:nr]...)
			}
		}
		changed = true
		if j < limit && b[j] == '-' {
			j++
		}
		i = j
	}
	return out, changed
}

// extractGRPCWebCandidatesForSecVec unpacks gRPC / gRPC-Web / Connect / Protobuf request frames
// (including grpc-web-text base64 and flag=0x01 gzip/deflate/br compressed frames) and submits
// printable UTF-8 string fields into the Top-16 candidate heap.
func extractGRPCWebCandidatesForSecVec(
	ctLower string,
	body []byte,
	res *secvecDissectResult,
	add func(secvec.ParamLocation, string, string, float32),
) bool {
	if len(body) < 3 {
		return false
	}
	raw := body
	if strings.Contains(ctLower, "grpc-web-text") {
		clean := bytes.TrimSpace(raw)
		if len(clean) > MaxSecVecDecompressedBytes {
			clean = clean[:MaxSecVecDecompressedBytes]
		}
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		if n, err := base64.StdEncoding.Decode(dec, clean); err == nil && n >= 5 {
			raw = dec[:n]
		}
	}

	frames := 0
	rem := raw
	for len(rem) >= 5 && frames < 16 {
		flag := rem[0]
		if (flag &^ 0x81) != 0 {
			break
		}
		fLen := int(binary.BigEndian.Uint32(rem[1:5]))
		if fLen < 0 || fLen > MaxSecVecDecompressedBytes*4 || 5+fLen > len(rem) {
			break
		}
		frame := rem[5 : 5+fLen]
		rem = rem[5+fLen:]
		frames++
		if fLen == 0 {
			continue
		}
		if (flag & 0x01) != 0 {
			if dec, trunc, ok := readGzipBoundedEdge(frame, MaxSecVecDecompressedBytes); ok {
				frame = dec
				res.decompressed = true
				if trunc {
					res.bombTruncated = true
				}
			} else if dec, trunc, ok := readBrotliBoundedEdge(frame, MaxSecVecDecompressedBytes); ok {
				frame = dec
				res.decompressed = true
				if trunc {
					res.bombTruncated = true
				}
			}
		}
		if (flag & 0x80) != 0 {
			continue
		}
		trim := bytes.TrimSpace(frame)
		if len(trim) > 0 && (trim[0] == '{' || trim[0] == '[' || strings.Contains(ctLower, "+json")) {
			scanJSONStreamForSecVec(trim, false, 0, res, add)
			continue
		}
		extractProtobufFieldsForEdge(frame, 0, add)
	}
	if frames > 0 {
		return true
	}
	if strings.Contains(ctLower, "protobuf") || strings.Contains(ctLower, "proto") {
		return extractProtobufFieldsForEdge(raw, 0, add) > 0
	}
	return false
}

func readEdgeProtoVarint(b []byte) (uint64, int) {
	var val uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		val |= uint64(c&0x7f) << uint(7*i)
		if c < 0x80 {
			return val, i + 1
		}
	}
	return 0, 0
}

func extractProtobufFieldsForEdge(b []byte, depth int, add func(secvec.ParamLocation, string, string, float32)) int {
	if len(b) == 0 || depth > 4 {
		return 0
	}
	added := 0
	pos := 0
	for pos < len(b) && added < 32 {
		tag, nTag := readEdgeProtoVarint(b[pos:])
		if nTag == 0 || tag == 0 {
			break
		}
		pos += nTag
		fieldNum := int(tag >> 3)
		wireType := int(tag & 0x07)
		if fieldNum <= 0 || fieldNum > 536870911 {
			break
		}
		valid := true
		switch wireType {
		case 0:
			_, nV := readEdgeProtoVarint(b[pos:])
			if nV == 0 {
				valid = false
			}
			pos += nV
		case 1:
			if pos+8 > len(b) {
				valid = false
			}
			pos += 8
		case 5:
			if pos+4 > len(b) {
				valid = false
			}
			pos += 4
		case 2:
			lVal, nL := readEdgeProtoVarint(b[pos:])
			if nL == 0 || lVal > uint64(len(b)-pos-nL) {
				valid = false
				break
			}
			pos += nL
			seg := b[pos : pos+int(lVal)]
			pos += int(lVal)
			if len(seg) == 0 {
				continue
			}
			if isMostlyPrintableUTF8(seg) {
				add(secvec.LocBody, "grpc."+strconv.Itoa(fieldNum), string(seg), 0.5)
				added++
			} else if depth < 3 && len(seg) >= 3 {
				added += extractProtobufFieldsForEdge(seg, depth+1, add)
			}
		default:
			valid = false
		}
		if !valid {
			break
		}
	}
	return added
}
