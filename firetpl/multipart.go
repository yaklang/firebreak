package firetpl

import (
	"bytes"
	"io"
	"mime"
	stdmultipart "mime/multipart"
	"net/textproto"
	"strings"

	"github.com/yaklang/yaklang/common/utils/lowhttp"
	yakmultipart "github.com/yaklang/yaklang/common/utils/multipart"
)

const (
	MaxMultipartParts        = 64
	MaxMultipartPartHeader   = 4 << 10
	MaxMultipartFieldBytes   = 16 << 10
	MaxMultipartFileHead     = 8 << 10
	MaxMultipartInspectBytes = 256 << 10
)

type MultipartPart struct {
	Name           string `json:"name,omitempty"`
	Filename       string `json:"filename,omitempty"`
	ContentType    string `json:"contentType,omitempty"`
	RawHeader      string `json:"rawHeader,omitempty"`
	TextValue      string `json:"textValue,omitempty"`
	FileHead       []byte `json:"-"`
	Size           int    `json:"size"`
	IsFile         bool   `json:"isFile"`
	VerifiedBinary bool   `json:"verifiedBinary,omitempty"`
}

// MultipartView exposes pre-indexed views of multipart/form-data parts so
// streaming large file uploads can inspect filenames, part headers, form fields,
// and leading file bytes without holding full binary uploads in text buffers.
type MultipartView struct {
	Boundary          string
	Parts             []MultipartPart
	FileCount         int
	Truncated         bool
	Malformed         bool
	HasVerifiedBinary bool
	FilenamesBuf      string
	PartHeadersBuf    string
	FieldsBuf         string
	FileHeadsBuf      string
	TextOnlyRaw       string
	CombinedRaw       string
}

// IsVerifiedBinaryMediaBytes returns true when head carries an authentic binary media/archive
// magic signature (PNG, JPEG, GIF, PDF, WebP, WOFF/WOFF2, ZIP), filename does not end in a
// script/markup extension, and the leading bytes contain zero polyglot script markers.
func IsVerifiedBinaryMediaBytes(head []byte, filename string) bool {
	if len(head) < 4 {
		return false
	}
	lowerFn := strings.ToLower(strings.TrimSpace(filename))
	for _, dangerousExt := range []string{
		".php", ".php3", ".php4", ".php5", ".phtml", ".phar",
		".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx",
		".html", ".htm", ".xhtml", ".svg", ".xml", ".xsl",
		".js", ".mjs", ".sh", ".py", ".pl", ".rb", ".cgi",
	} {
		if strings.HasSuffix(lowerFn, dangerousExt) {
			return false
		}
	}
	magicOK := false
	switch {
	case len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		magicOK = true
	case head[0] == 0xff && head[1] == 0xd8 && head[2] == 0xff:
		magicOK = true
	case len(head) >= 6 && (bytes.Equal(head[:6], []byte("GIF87a")) || bytes.Equal(head[:6], []byte("GIF89a"))):
		magicOK = true
	case len(head) >= 5 && bytes.Equal(head[:5], []byte("%PDF-")):
		magicOK = true
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")):
		magicOK = true
	case bytes.Equal(head[:4], []byte("wOFF")) || bytes.Equal(head[:4], []byte("wOF2")):
		magicOK = true
	case bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}):
		magicOK = true
	case head[0] == 0x1f && head[1] == 0x8b && head[2] == 0x08:
		magicOK = true
	}
	if !magicOK {
		return false
	}
	checkLen := len(head)
	if checkLen > 1024 {
		checkLen = 1024
	}
	prefixLower := bytes.ToLower(head[:checkLen])
	for _, polyglot := range [][]byte{[]byte("<?php"), []byte("<?="), []byte("<script"), []byte("<%"), []byte("<!entity")} {
		if bytes.Contains(prefixLower, polyglot) {
			return false
		}
	}
	return true
}

// IsMultipartRequest returns true when Content-Type indicates multipart/* or
// when body starts with a multipart boundary marker matching lowhttp semantics.
func IsMultipartRequest(contentType string, peekBody []byte) (bool, string) {
	if ct := strings.TrimSpace(contentType); ct != "" {
		mediaType, params, err := mime.ParseMediaType(ct)
		if err == nil && strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
			return true, params["boundary"]
		}
		if strings.Contains(strings.ToLower(ct), "multipart/") {
			if idx := strings.Index(strings.ToLower(ct), "boundary="); idx >= 0 {
				b := strings.TrimSpace(ct[idx+len("boundary="):])
				if semi := strings.IndexByte(b, ';'); semi >= 0 {
					b = strings.TrimSpace(b[:semi])
				}
				b = strings.Trim(b, `"'`)
				return true, b
			}
			return true, ""
		}
	}
	if len(peekBody) > 4 && bytes.HasPrefix(peekBody, []byte("--")) {
		if b := lowhttp.ExtractBoundaryFromBody(peekBody); b != "" {
			return true, b
		}
		// Extract boundary from first line even when body was truncated before closing `--`
		if nl := bytes.IndexByte(peekBody, '\n'); nl > 2 && nl <= 256 {
			cand := strings.TrimSpace(string(bytes.TrimSuffix(peekBody[2:nl], []byte("\r"))))
			if cand != "" && !strings.ContainsAny(cand, " \t<>") {
				return true, cand
			}
		}
	}
	return false, ""
}

// InspectMultipart parses an HTTP multipart body using a zero-copy boundary-skipping
// scanner backed by yaklang's evasion-tolerant multipart parser (supporting bare `\n`
// line endings, preamble anomalies, and multi-megabyte binary parts without copying full
// image/video streams, so trailing form fields after multi-MB files are 100% extracted).
func InspectMultipart(contentType string, peekBody []byte, maxBytes int) *MultipartView {
	isMP, ctBoundary := IsMultipartRequest(contentType, peekBody)
	if !isMP || len(peekBody) == 0 {
		return nil
	}
	if maxBytes <= 0 || maxBytes > MaxMultipartInspectBytes {
		maxBytes = MaxMultipartInspectBytes
	}

	ctLower := strings.ToLower(strings.TrimSpace(contentType))
	missingOrAmbiguousCTBoundary := strings.Contains(ctLower, "multipart/") &&
		(ctBoundary == "" || strings.Count(ctLower, "boundary=") > 1)

	effBoundary := ctBoundary
	if effBoundary == "" {
		effBoundary = sniffLeadingBoundary(peekBody)
	}

	var view *MultipartView
	if effBoundary != "" {
		view = scanMultipartZeroCopyJump(effBoundary, peekBody, maxBytes)
	}
	if view == nil || len(view.Parts) == 0 {
		data := peekBody
		truncated := false
		if len(data) > maxBytes {
			data = data[:maxBytes]
			truncated = true
		}
		view = parseWithYakMultipart(data)
		if (view == nil || len(view.Parts) == 0) && ctBoundary != "" {
			if stdView := parseWithStdMultipart(ctBoundary, data); stdView != nil && len(stdView.Parts) > 0 {
				view = stdView
			}
		}
		if view != nil && truncated {
			view.Truncated = true
		}
	}
	if view == nil || len(view.Parts) == 0 {
		// Only flag WAFFLED parser-differential anomaly when the body actually contains multipart
		// delimiter/header framing ("--" + Content-Disposition) that a permissive backend could parse
		// differently; a plain dummy body (e.g. "demo") has zero parser differential across engines.
		hasRawMPFraming := bytes.Contains(peekBody, []byte("--")) &&
			bytes.Contains(bytes.ToLower(peekBody), []byte("content-disposition"))
		return &MultipartView{
			Boundary:  ctBoundary,
			Malformed: strings.TrimSpace(contentType) != "" && hasRawMPFraming,
		}
	}
	if missingOrAmbiguousCTBoundary {
		view.Malformed = true
	}
	if view.Boundary == "" {
		view.Boundary = effBoundary
	}
	finalizeMultipartBuffers(view)
	return view
}

func sniffLeadingBoundary(data []byte) string {
	trim := bytes.TrimLeft(data, " \t\r\n")
	if !bytes.HasPrefix(trim, []byte("--")) {
		return ""
	}
	nl := bytes.IndexByte(trim, '\n')
	if nl <= 2 || nl > 260 {
		return ""
	}
	b := strings.TrimSpace(string(bytes.TrimSuffix(trim[2:nl], []byte("\r"))))
	b = strings.TrimSuffix(b, "--")
	return b
}

// scanMultipartZeroCopyJump locates `--boundary` markers via SIMD bytes.Index across arbitrarily
// large buffers (e.g. 5 MiB PNG upload + trailing form fields), decoding part headers with tolerant
// LF/CRLF parsing and retaining only bounded text fields + 8 KiB file heads.
func scanMultipartZeroCopyJump(boundary string, data []byte, maxExtractBytes int) *MultipartView {
	delim := []byte("--" + boundary)
	first := bytes.Index(data, delim)
	if first < 0 {
		return nil
	}
	view := &MultipartView{Boundary: boundary}
	totalFieldBytes := 0
	totalFileBytes := 0
	pos := first

	for pos < len(data) && len(view.Parts) < MaxMultipartParts {
		afterDelim := pos + len(delim)
		if afterDelim >= len(data) {
			break
		}
		// Check closing `--boundary--`
		if afterDelim+2 <= len(data) && data[afterDelim] == '-' && data[afterDelim+1] == '-' {
			break
		}
		nl := bytes.IndexByte(data[afterDelim:], '\n')
		if nl < 0 {
			view.Truncated = true
			break
		}
		partStart := afterDelim + nl + 1
		if partStart > len(data) {
			break
		}

		// Locate next `\n--boundary`
		nextRel := findNextBoundaryOffset(data[partStart:], delim)
		var partRaw []byte
		var nextPos int
		if nextRel < 0 {
			partRaw = data[partStart:]
			view.Truncated = true
			nextPos = len(data)
		} else {
			bodyEnd := partStart + nextRel
			if bodyEnd > partStart && data[bodyEnd-1] == '\n' {
				bodyEnd--
				if bodyEnd > partStart && data[bodyEnd-1] == '\r' {
					bodyEnd--
				}
			}
			partRaw = data[partStart:bodyEnd]
			nextPos = partStart + nextRel
		}

		hdrBytes, bodyBytes, ok := splitPartHeaderAndBodyTolerant(partRaw)
		if !ok {
			pos = nextPos
			continue
		}
		if len(hdrBytes) > MaxMultipartPartHeader {
			hdrBytes = hdrBytes[:MaxMultipartPartHeader]
		}
		name, filename, ct, malformedHdr := parsePartHeaderFieldsTolerant(hdrBytes)
		if malformedHdr {
			view.Malformed = true
		}
		isFile := filename != ""
		if isFile {
			view.FileCount++
		}
		mp := MultipartPart{
			Name:        name,
			Filename:    filename,
			ContentType: ct,
			RawHeader:   string(hdrBytes),
			Size:        len(bodyBytes),
			IsFile:      isFile,
		}
		if isFile {
			headSlice := bodyBytes
			if len(headSlice) > MaxMultipartFileHead {
				headSlice = headSlice[:MaxMultipartFileHead]
			}
			mp.VerifiedBinary = IsVerifiedBinaryMediaBytes(headSlice, filename)
			if mp.VerifiedBinary {
				view.HasVerifiedBinary = true
			}
			if totalFileBytes < maxExtractBytes {
				remain := maxExtractBytes - totalFileBytes
				if len(headSlice) > remain {
					headSlice = headSlice[:remain]
				}
				copied := make([]byte, len(headSlice))
				copy(copied, headSlice)
				mp.FileHead = copied
				totalFileBytes += len(copied)
			}
		} else {
			fieldSlice := bodyBytes
			if len(fieldSlice) > MaxMultipartFieldBytes {
				fieldSlice = fieldSlice[:MaxMultipartFieldBytes]
				view.Truncated = true
			}
			if totalFieldBytes < maxExtractBytes {
				remain := maxExtractBytes - totalFieldBytes
				if len(fieldSlice) > remain {
					fieldSlice = fieldSlice[:remain]
					view.Truncated = true
				}
				mp.TextValue = string(fieldSlice)
				totalFieldBytes += len(fieldSlice)
			}
		}
		view.Parts = append(view.Parts, mp)
		pos = nextPos
	}
	return view
}

func findNextBoundaryOffset(buf, delim []byte) int {
	searchFrom := 0
	for searchFrom < len(buf) {
		idx := bytes.Index(buf[searchFrom:], delim)
		if idx < 0 {
			return -1
		}
		abs := searchFrom + idx
		if abs == 0 || buf[abs-1] == '\n' {
			after := abs + len(delim)
			if after == len(buf) || buf[after] == '\r' || buf[after] == '\n' ||
				(after+1 < len(buf) && buf[after] == '-' && buf[after+1] == '-') {
				return abs
			}
		}
		searchFrom = abs + 2
	}
	return -1
}

func splitPartHeaderAndBodyTolerant(part []byte) (hdr, body []byte, ok bool) {
	if idx := bytes.Index(part, []byte("\r\n\r\n")); idx >= 0 {
		return part[:idx], part[idx+4:], true
	}
	if idx := bytes.Index(part, []byte("\n\n")); idx >= 0 {
		return part[:idx], part[idx+2:], true
	}
	// Handle CRLF followed by bare LF or vice versa
	for i := 0; i+2 < len(part); i++ {
		if part[i] == '\n' {
			if part[i+1] == '\n' {
				return part[:i], part[i+2:], true
			}
			if part[i+1] == '\r' && i+2 < len(part) && part[i+2] == '\n' {
				return part[:i], part[i+3:], true
			}
		}
	}
	return nil, nil, false
}

func hasDuplicateDispositionNameParam(val string) bool {
	lv := strings.ToLower(val)
	count := 0
	for i := 0; i+5 <= len(lv); i++ {
		if lv[i:i+5] == "name=" {
			if i == 0 || lv[i-1] == ';' || lv[i-1] == ' ' || lv[i-1] == '\t' {
				count++
				if count > 1 {
					return true
				}
			}
		}
	}
	return false
}

func parsePartHeaderFieldsTolerant(hdrBytes []byte) (name, filename, contentType string, malformed bool) {
	dispHeaders := 0
	for _, rawLine := range bytes.Split(hdrBytes, []byte("\n")) {
		line := strings.TrimSpace(string(bytes.TrimSuffix(rawLine, []byte("\r"))))
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch kl {
		case "content-type":
			contentType = val
		case "content-disposition":
			dispHeaders++
			if dispHeaders > 1 || hasDuplicateDispositionNameParam(val) {
				malformed = true
			}
			_, params, err := mime.ParseMediaType(val)
			if err == nil {
				if name == "" {
					name = params["name"]
				}
				if filename == "" {
					filename = params["filename"]
				}
			}
			// Fallback extraction preserving uncleaned traversal filenames (`../../a.php`) or malformed quotes
			if name == "" {
				name = extractLooseParam(val, "name")
			}
			if filename == "" {
				filename = extractLooseParam(val, "filename")
			}
		}
	}
	return name, filename, contentType, malformed
}

func extractLooseParam(headerVal, key string) string {
	lower := strings.ToLower(headerVal)
	needle := key + "="
	idx := strings.Index(lower, needle)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(headerVal[idx+len(needle):])
	if len(rest) == 0 {
		return ""
	}
	if rest[0] == '"' || rest[0] == '\'' {
		q := rest[0]
		rest = rest[1:]
		if end := strings.IndexByte(rest, q); end >= 0 {
			return rest[:end]
		}
		return rest
	}
	if semi := strings.IndexByte(rest, ';'); semi >= 0 {
		return strings.TrimSpace(rest[:semi])
	}
	return rest
}

func parseWithYakMultipart(data []byte) *MultipartView {
	reader := yakmultipart.NewReader(bytes.NewReader(data))
	view := &MultipartView{}
	totalFieldBytes := 0
	totalFileBytes := 0

	for len(view.Parts) < MaxMultipartParts {
		part, err := reader.NextPart()
		if err != nil {
			if err != io.EOF {
				view.Truncated = true
			}
			break
		}
		if part == nil {
			break
		}
		if view.Boundary == "" {
			view.Boundary = reader.Boundary()
		}
		rawHdrBytes, _ := part.ReadRawHeader()
		if len(rawHdrBytes) > MaxMultipartPartHeader {
			rawHdrBytes = rawHdrBytes[:MaxMultipartPartHeader]
		}
		rawHdr := string(rawHdrBytes)
		name := part.FormName(false)
		filename := part.FileName(false)
		ct := part.GetHeader("Content-Type", true)
		if name == "" && filename == "" {
			name, filename = parseDispositionFallback(part.Header)
		}

		bodyCap := MaxMultipartFieldBytes
		isFile := filename != ""
		if isFile {
			bodyCap = MaxMultipartFileHead
			view.FileCount++
		}
		bodySlice, partTrunc, _ := readLimitedPart(part, bodyCap)
		if partTrunc {
			view.Truncated = true
		}

		mp := MultipartPart{
			Name:        name,
			Filename:    filename,
			ContentType: ct,
			RawHeader:   rawHdr,
			Size:        len(bodySlice),
			IsFile:      isFile,
		}
		if isFile {
			mp.VerifiedBinary = IsVerifiedBinaryMediaBytes(bodySlice, filename)
			if mp.VerifiedBinary {
				view.HasVerifiedBinary = true
			}
			if totalFileBytes < MaxMultipartInspectBytes {
				remain := MaxMultipartInspectBytes - totalFileBytes
				if len(bodySlice) > remain {
					bodySlice = bodySlice[:remain]
					view.Truncated = true
				}
				mp.FileHead = bodySlice
				totalFileBytes += len(bodySlice)
			}
		} else {
			if totalFieldBytes < MaxMultipartInspectBytes {
				remain := MaxMultipartInspectBytes - totalFieldBytes
				if len(bodySlice) > remain {
					bodySlice = bodySlice[:remain]
					view.Truncated = true
				}
				mp.TextValue = string(bodySlice)
				totalFieldBytes += len(bodySlice)
			}
		}
		view.Parts = append(view.Parts, mp)
	}
	return view
}

func parseWithStdMultipart(boundary string, data []byte) *MultipartView {
	reader := stdmultipart.NewReader(bytes.NewReader(data), boundary)
	view := &MultipartView{Boundary: boundary}
	totalFieldBytes := 0
	totalFileBytes := 0

	for len(view.Parts) < MaxMultipartParts {
		part, err := reader.NextRawPart()
		if err != nil {
			if err != io.EOF {
				view.Truncated = true
			}
			break
		}
		name := part.FormName()
		filename := rawDispositionFilename(part.Header)
		if filename == "" {
			filename = part.FileName()
		}
		ct := part.Header.Get("Content-Type")
		var hdrBuf strings.Builder
		for k, vals := range part.Header {
			for _, v := range vals {
				if hdrBuf.Len()+len(k)+len(v)+4 > MaxMultipartPartHeader {
					break
				}
				hdrBuf.WriteString(k)
				hdrBuf.WriteString(": ")
				hdrBuf.WriteString(v)
				hdrBuf.WriteString("\r\n")
			}
		}

		isFile := filename != ""
		bodyCap := MaxMultipartFieldBytes
		if isFile {
			bodyCap = MaxMultipartFileHead
			view.FileCount++
		}
		bodySlice, partTrunc, _ := readLimitedPart(part, bodyCap)
		_ = part.Close()
		if partTrunc {
			view.Truncated = true
		}
		mp := MultipartPart{
			Name:        name,
			Filename:    filename,
			ContentType: ct,
			RawHeader:   hdrBuf.String(),
			Size:        len(bodySlice),
			IsFile:      isFile,
		}
		if isFile {
			mp.VerifiedBinary = IsVerifiedBinaryMediaBytes(bodySlice, filename)
			if mp.VerifiedBinary {
				view.HasVerifiedBinary = true
			}
			if totalFileBytes < MaxMultipartInspectBytes {
				mp.FileHead = bodySlice
				totalFileBytes += len(bodySlice)
			}
		} else {
			if totalFieldBytes < MaxMultipartInspectBytes {
				mp.TextValue = string(bodySlice)
				totalFieldBytes += len(bodySlice)
			}
		}
		view.Parts = append(view.Parts, mp)
	}
	return view
}

func rawDispositionFilename(hdr textproto.MIMEHeader) string {
	cd := hdr.Get("Content-Disposition")
	if cd == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(cd)
	if err == nil && params["filename"] != "" {
		return params["filename"]
	}
	return ""
}

func parseDispositionFallback(hdr textproto.MIMEHeader) (string, string) {
	cd := hdr.Get("Content-Disposition")
	if cd == "" {
		return "", ""
	}
	_, params, err := mime.ParseMediaType(cd)
	if err != nil {
		return "", ""
	}
	return params["name"], params["filename"]
}

func readLimitedPart(r io.Reader, limit int) ([]byte, bool, error) {
	buf := make([]byte, limit+1)
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return buf[:n], false, err
	}
	if n > limit {
		return buf[:limit], true, nil
	}
	return buf[:n], false, nil
}

func finalizeMultipartBuffers(v *MultipartView) {
	var fn, ph, fd, fh, textOnly, all strings.Builder
	for i, part := range v.Parts {
		if i > 0 {
			fn.WriteByte('\n')
			ph.WriteByte('\n')
			fd.WriteByte('\n')
			fh.WriteByte('\n')
			textOnly.WriteByte('\n')
			all.WriteByte('\n')
		}
		if part.Filename != "" {
			fn.WriteString(part.Filename)
		}
		if part.RawHeader != "" {
			ph.WriteString(part.RawHeader)
			textOnly.WriteString(part.RawHeader)
			textOnly.WriteByte('\n')
			all.WriteString(part.RawHeader)
			all.WriteByte('\n')
		}
		if !part.IsFile && (part.Name != "" || part.TextValue != "") {
			fd.WriteString(part.Name)
			fd.WriteByte('=')
			fd.WriteString(part.TextValue)
			textOnly.WriteString(part.Name)
			textOnly.WriteByte('=')
			textOnly.WriteString(part.TextValue)
			all.WriteString(part.Name)
			all.WriteByte('=')
			all.WriteString(part.TextValue)
		}
		if len(part.FileHead) > 0 {
			fh.Write(part.FileHead)
			all.Write(part.FileHead)
			if !part.VerifiedBinary {
				textOnly.Write(part.FileHead)
			}
		}
	}
	v.FilenamesBuf = fn.String()
	v.PartHeadersBuf = ph.String()
	v.FieldsBuf = fd.String()
	v.FileHeadsBuf = fh.String()
	v.TextOnlyRaw = textOnly.String()
	v.CombinedRaw = all.String()
}
