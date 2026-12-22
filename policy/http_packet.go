package policy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// DetectHTTPProto resolves the true wire protocol version (preferring
// X-Firebreak-Proto propagated by an upstream reverse proxy such as Nginx).
func DetectHTTPProto(r *http.Request) string {
	if r == nil {
		return "HTTP/1.1"
	}
	if p := normalizeProtoLabel(r.Header.Get("X-Firebreak-Proto")); p != "" {
		return p
	}
	if p := normalizeProtoLabel(r.Proto); p != "" {
		return p
	}
	return "HTTP/1.1"
}

func normalizeProtoLabel(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "HTTP/1.0":
		return "HTTP/1.0"
	case "HTTP/1.1":
		return "HTTP/1.1"
	case "HTTP/2.0", "HTTP/2":
		return "HTTP/2.0"
	case "HTTP/3.0", "HTTP/3":
		return "HTTP/3.0"
	default:
		return ""
	}
}

// SampleFromHTTPRequest captures the complete HTTP request context needed by
// FireTpl, Yak, and Suricata engines to inspect headers and reconstruct
// faithful raw HTTP/1.1 wire packets. Internal Firebreak hop headers are stripped.
// inspectionBody must be immutable for the lifetime of the returned Sample.
func SampleFromHTTPRequest(r *http.Request, clientIP string, inspectionBody []byte) Sample {
	host := r.Host
	wireHost := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	headers := make(map[string][]string, len(r.Header)+1)
	order := make([]string, 0, len(r.Header)+1)
	for name, values := range r.Header {
		if strings.EqualFold(name, "X-Firebreak-Real-IP") ||
			strings.EqualFold(name, "X-Firebreak-Entry") ||
			strings.EqualFold(name, "X-Firebreak-Proto") {
			continue
		}
		copied := make([]string, len(values))
		copy(copied, values)
		headers[name] = copied
		order = append(order, name)
	}
	sort.Strings(order)
	if wireHost != "" && findHeaderKey(headers, "Host") == "" {
		headers["Host"] = []string{wireHost}
		order = append([]string{"Host"}, order...)
	}
	proto := r.Proto
	if proto == "" || strings.HasPrefix(proto, "HTTP/2") || strings.HasPrefix(proto, "HTTP/3") {
		proto = "HTTP/1.1"
	}
	path := "/"
	query := ""
	if r.URL != nil {
		query = r.URL.RawQuery
		if r.RequestURI != "" && strings.HasPrefix(r.RequestURI, "/") {
			path = r.RequestURI
		} else if query == "" && r.URL.RawPath == "" && r.URL.Opaque == "" && r.URL.Path != "" && !strings.ContainsAny(r.URL.Path, "% ?#") {
			path = r.URL.Path
		} else {
			path = r.URL.RequestURI()
		}
	}
	bodyStr := ""
	if len(inspectionBody) > 0 {
		bodyStr = unsafe.String(unsafe.SliceData(inspectionBody), len(inspectionBody))
	}
	return Sample{
		IP:          clientIP,
		Host:        host,
		Path:        path,
		Method:      r.Method,
		Body:        bodyStr,
		Proto:       proto,
		Query:       query,
		Headers:     headers,
		HeaderOrder: order,
	}
}

func findHeaderKey(headers map[string][]string, name string) string {
	if _, ok := headers[name]; ok {
		return name
	}
	canonical := http.CanonicalHeaderKey(name)
	if _, ok := headers[canonical]; ok {
		return canonical
	}
	for k := range headers {
		if strings.EqualFold(k, name) {
			return k
		}
	}
	return ""
}

// Header returns the case-insensitive value for name across Headers.
// Cookie headers are joined with "; ", other multi-value headers with ", ".
func (s Sample) Header(name string) string {
	if len(s.Headers) == 0 || name == "" {
		return ""
	}
	key := findHeaderKey(s.Headers, name)
	if key == "" {
		return ""
	}
	vals := s.Headers[key]
	if len(vals) == 0 {
		return ""
	}
	if len(vals) == 1 {
		return vals[0]
	}
	if strings.EqualFold(name, "Cookie") {
		return strings.Join(vals, "; ")
	}
	return strings.Join(vals, ", ")
}

func (s Sample) UserAgent() string   { return s.Header("User-Agent") }
func (s Sample) Cookie() string      { return s.Header("Cookie") }
func (s Sample) Referer() string     { return s.Header("Referer") }
func (s Sample) ContentType() string { return s.Header("Content-Type") }

// QueryString returns the raw query string without a leading '?'.
func (s Sample) QueryString() string {
	if s.Query != "" {
		return s.Query
	}
	if idx := strings.IndexByte(s.Path, '?'); idx >= 0 {
		return s.Path[idx+1:]
	}
	return ""
}

// FlatHeaders returns a lowercased single-value map suitable for Yak rules.
func (s Sample) FlatHeaders() map[string]string {
	out := make(map[string]string, len(s.Headers))
	for name, vals := range s.Headers {
		lower := strings.ToLower(name)
		if len(vals) == 1 {
			out[lower] = vals[0]
		} else if len(vals) > 1 {
			if lower == "cookie" {
				out[lower] = strings.Join(vals, "; ")
			} else {
				out[lower] = strings.Join(vals, ", ")
			}
		}
	}
	return out
}

func (s Sample) orderedHeaderKeys() []string {
	if len(s.Headers) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(s.Headers))
	keys := make([]string, 0, len(s.Headers))
	for _, k := range s.HeaderOrder {
		if _, ok := s.Headers[k]; ok && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if len(keys) < len(s.Headers) {
		rest := make([]string, 0, len(s.Headers)-len(keys))
		for k := range s.Headers {
			if !seen[k] {
				rest = append(rest, k)
			}
		}
		sort.Strings(rest)
		keys = append(keys, rest...)
	}
	return keys
}

// HeaderBlock renders all request headers as "Name: Value\r\n" lines.
func (s Sample) HeaderBlock() string {
	if len(s.Headers) == 0 {
		return ""
	}
	var b strings.Builder
	for _, k := range s.orderedHeaderKeys() {
		for _, v := range s.Headers[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

func (s Sample) effectiveProto() string {
	if s.Proto == "HTTP/1.0" || s.Proto == "HTTP/1.1" {
		return s.Proto
	}
	return "HTTP/1.1"
}

func (s Sample) effectiveRequestTarget() string {
	target := s.Path
	if target == "" {
		target = "/"
	}
	if s.Query != "" && !strings.Contains(target, "?") {
		target += "?" + s.Query
	}
	return target
}

// WriteRawHTTPPacket reconstructs a faithful HTTP/1.1 wire request packet into
// buf, preserving original headers, request target, protocol version, and
// accurate Content-Length matching the body bytes.
func WriteRawHTTPPacket(buf *bytes.Buffer, s Sample) error {
	if s.RawRequest != "" {
		raw := s.RawRequest
		// Normalize LF-only test fixtures to CRLF while preserving already-CRLF packets.
		if !strings.Contains(raw, "\r\n") && strings.Contains(raw, "\n") {
			raw = strings.ReplaceAll(raw, "\n", "\r\n")
		}
		buf.WriteString(raw)
		if !strings.Contains(raw, "\r\n\r\n") {
			if !strings.HasSuffix(raw, "\r\n") {
				buf.WriteString("\r\n")
			}
			buf.WriteString("\r\n")
		}
		return nil
	}
	method := s.Method
	if method == "" {
		method = http.MethodGet
	}
	target := s.effectiveRequestTarget()
	proto := s.effectiveProto()
	wireHost := s.Header("Host")
	if wireHost == "" {
		wireHost = s.Host
	}
	if wireHost == "" {
		wireHost = "gateway.invalid"
	}
	if strings.ContainsAny(method, " \t\r\n\x00") || strings.ContainsAny(target, "\r\n\x00") || strings.ContainsAny(wireHost, "\r\n\x00") {
		return fmt.Errorf("HTTP 请求行或 Host 包含非法控制字符")
	}

	buf.WriteString(method)
	buf.WriteByte(' ')
	buf.WriteString(target)
	buf.WriteByte(' ')
	buf.WriteString(proto)
	buf.WriteString("\r\nHost: ")
	buf.WriteString(wireHost)
	buf.WriteString("\r\n")

	hasContentLength := false
	for _, name := range s.orderedHeaderKeys() {
		if strings.EqualFold(name, "Host") ||
			strings.EqualFold(name, "Transfer-Encoding") ||
			strings.EqualFold(name, "X-Firebreak-Real-IP") ||
			strings.EqualFold(name, "X-Firebreak-Entry") ||
			strings.EqualFold(name, "X-Firebreak-Proto") {
			continue
		}
		if strings.EqualFold(name, "Content-Length") {
			// Re-emit exact Content-Length below so decompressed or normalized
			// inspection bodies never get truncated by stale wire lengths.
			hasContentLength = true
			continue
		}
		if strings.ContainsAny(name, ":\r\n\x00 ") {
			continue
		}
		for _, value := range s.Headers[name] {
			if strings.ContainsAny(value, "\r\n\x00") {
				value = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(value)
			}
			buf.WriteString(name)
			buf.WriteString(": ")
			buf.WriteString(value)
			buf.WriteString("\r\n")
		}
	}
	if len(s.Body) > 0 || hasContentLength {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.Itoa(len(s.Body)))
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.WriteString(s.Body)
	return nil
}

// RawHTTPPacket returns the reconstructed raw HTTP/1.1 wire packet bytes.
func (s Sample) RawHTTPPacket() ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteRawHTTPPacket(&buf, s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseRawHTTPPacket parses a raw HTTP/1.x request packet into a Sample,
// preserving header order, multi-value headers, raw URI, query, and body.
func ParseRawHTTPPacket(raw []byte) (Sample, error) {
	if len(raw) == 0 {
		return Sample{}, fmt.Errorf("原始 HTTP 数据包为空")
	}
	normalized := raw
	if !bytes.Contains(normalized, []byte("\r\n")) && bytes.Contains(normalized, []byte("\n")) {
		normalized = bytes.ReplaceAll(normalized, []byte("\n"), []byte("\r\n"))
	}
	if !bytes.Contains(normalized, []byte("\r\n\r\n")) {
		if !bytes.HasSuffix(normalized, []byte("\r\n")) {
			normalized = append(append([]byte(nil), normalized...), '\r', '\n')
		}
		normalized = append(normalized, '\r', '\n')
	}
	// Preserve exact header order from the wire block before net/http canonicalization.
	headerBlock, _, _ := bytes.Cut(normalized, []byte("\r\n\r\n"))
	lines := bytes.Split(headerBlock, []byte("\r\n"))
	if len(lines) == 0 {
		return Sample{}, fmt.Errorf("原始 HTTP 请求行缺失")
	}
	order := make([]string, 0, len(lines))
	seen := map[string]bool{}
	rawHeaders := map[string][]string{}
	for _, line := range lines[1:] {
		if len(line) == 0 {
			continue
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			return Sample{}, fmt.Errorf("原始 HTTP 请求头格式无效")
		}
		name := strings.TrimSpace(string(k))
		if name == "" {
			return Sample{}, fmt.Errorf("原始 HTTP 请求头名称为空")
		}
		val := strings.TrimSpace(string(v))
		if !seen[name] {
			seen[name] = true
			order = append(order, name)
		}
		rawHeaders[name] = append(rawHeaders[name], val)
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(normalized)))
	if err != nil {
		return Sample{}, fmt.Errorf("原始 HTTP 数据包解析失败：%w", err)
	}
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(req.Body, (2<<20)+1))
	if err != nil {
		return Sample{}, fmt.Errorf("读取原始 HTTP 正文失败：%w", err)
	}
	host := req.Host
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return Sample{
		Host:        host,
		Path:        req.RequestURI,
		Method:      req.Method,
		Body:        string(body),
		Proto:       req.Proto,
		Query:       req.URL.RawQuery,
		Headers:     rawHeaders,
		HeaderOrder: order,
		RawRequest:  string(normalized),
	}, nil
}

// buildSuricataFlowPacket synthesizes a valid Ethernet+IP+TCP packet carrying
// the real client IP so Suricata rules with IP/CIDR selectors match accurately.
func buildSuricataFlowPacket(srcIP string) (gopacket.Packet, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(srcIP))
	if err != nil || addr.Zone() != "" {
		return suricataTemplatePacket()
	}
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2},
	}
	tcp := &layers.TCP{
		SrcPort: 34567,
		DstPort: 80,
		ACK:     true,
		PSH:     true,
		Window:  4096,
	}
	var netLayer gopacket.NetworkLayer
	if addr.Is4() {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip4 := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IP(addr.AsSlice()),
			DstIP:    net.IPv4(10, 0, 0, 1),
		}
		if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
			return nil, err
		}
		netLayer = ip4
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolTCP,
			SrcIP:      net.IP(addr.AsSlice()),
			DstIP:      net.IPv6loopback,
		}
		if err := tcp.SetNetworkLayerForChecksum(ip6); err != nil {
			return nil, err
		}
		netLayer = ip6
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, netLayer.(gopacket.SerializableLayer), tcp, gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: firebreak.invalid\r\n\r\n"))); err != nil {
		return nil, err
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default), nil
}
