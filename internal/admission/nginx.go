package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/discovery"
)

type node = discovery.NginxDirective
type edit struct {
	start, end int
	text       string
}

func replace(data string, edits []edit) (string, error) {
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	previous := len(data)
	for _, e := range edits {
		if e.start < 0 || e.end > previous || e.start >= e.end {
			return "", errors.New("配置修改范围重叠，请重新检测")
		}
		data = data[:e.start] + e.text + data[e.end:]
		previous = e.start
	}
	return data, nil
}
func quote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}
func digest(value string) string { h := sha256.Sum256([]byte(value)); return hex.EncodeToString(h[:]) }
func normalized(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}
func validDomain(value string) bool {
	if ip := net.ParseIP(value); ip != nil {
		return true
	}
	if len(value) > 253 || value == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func realPath(path string) (string, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	return filepath.EvalSymlinks(p)
}
func readConfig(path string) (sourceFile, error) {
	info, e := os.Stat(path)
	if e != nil {
		return sourceFile{}, e
	}
	if !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return sourceFile{}, errors.New("配置必须为不超过 2 MB 的普通文件")
	}
	b, e := os.ReadFile(path)
	return sourceFile{Content: string(b), Mode: uint32(info.Mode().Perm())}, e
}
func walk(nodes []node, visit func(node)) {
	for _, n := range nodes {
		visit(n)
		walk(n.Children, visit)
	}
}
func includeMatches(pattern string) ([]string, error) {
	matches, e := filepath.Glob(pattern)
	if e != nil {
		return nil, e
	}
	if len(matches) == 0 && !strings.ContainsAny(pattern, "*?[") {
		return nil, fmt.Errorf("include 文件不存在：%s", pattern)
	}
	for i, p := range matches {
		matches[i], e = realPath(p)
		if e != nil {
			return nil, e
		}
	}
	sort.Strings(matches)
	return matches, nil
}

func (r *record) snapshot(directory string) (string, error) {
	paths := make([]string, 0, len(r.Original))
	for path := range r.Original {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	mapping := map[string]string{}
	for i, path := range paths {
		mapping[path] = filepath.Join(directory, fmt.Sprintf("%03d.conf", i))
	}
	r.Includes = nil
	for _, path := range paths {
		content := r.Original[path].Content
		if next, ok := r.Candidate[path]; ok {
			content = next
		}
		nodes, e := discovery.ParseNginxDocument(content)
		if e != nil {
			return "", e
		}
		var edits []edit
		var failure error
		walk(nodes, func(n node) {
			if n.Name != "include" || failure != nil {
				return
			}
			if len(n.Args) != 1 || strings.Contains(n.Args[0], "$") {
				failure = errors.New("动态 include 需要手动接入")
				return
			}
			pattern := n.Args[0]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(filepath.Dir(r.Root), pattern)
			}
			matches, e := includeMatches(pattern)
			if e != nil {
				failure = e
				return
			}
			r.Includes = append(r.Includes, includeSet{Pattern: pattern, Matches: matches})
			var directives []string
			for _, p := range matches {
				target, ok := mapping[p]
				if !ok {
					failure = fmt.Errorf("检测未完整覆盖 include：%s，请重新检测", p)
					return
				}
				directives = append(directives, "include "+quote(target)+";")
			}
			if len(directives) == 0 {
				directives = []string{"# empty include"}
			}
			edits = append(edits, edit{n.Start, n.End, strings.Join(directives, "\n")})
		})
		if failure != nil {
			return "", failure
		}
		content, e = replace(content, edits)
		if e != nil {
			return "", e
		}
		if e = os.WriteFile(mapping[path], []byte(content), 0600); e != nil {
			return "", e
		}
	}
	return mapping[r.Root], nil
}

// Expand only known, fingerprinted files; unrelated bytes are never reserialized.
func (r *record) expanded(nodes []node, depth int) ([]node, error) {
	if depth > 32 {
		return nil, errors.New("include 层级过深")
	}
	var out []node
	for _, n := range nodes {
		if n.Name == "include" {
			if len(n.Args) != 1 || strings.Contains(n.Args[0], "$") {
				return nil, errors.New("动态 include 需要手动接入")
			}
			pattern := n.Args[0]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(filepath.Dir(r.Root), pattern)
			}
			paths, e := includeMatches(pattern)
			if e != nil {
				return nil, e
			}
			for _, path := range paths {
				f, ok := r.Original[path]
				if !ok {
					return nil, errors.New("include 未被完整检测")
				}
				children, e := discovery.ParseNginxDocument(f.Content)
				if e != nil {
					return nil, e
				}
				children, e = r.expanded(children, depth+1)
				if e != nil {
					return nil, e
				}
				out = append(out, children...)
			}
		} else {
			children, e := r.expanded(n.Children, depth+1)
			if e != nil {
				return nil, e
			}
			n.Children = children
			out = append(out, n)
		}
	}
	return out, nil
}
func directiveText(n node) string {
	args := []string{n.Name}
	for _, a := range n.Args {
		args = append(args, quote(a))
	}
	return strings.Join(args, " ") + ";\n"
}
func (r *record) port() (int, error) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return 0, e
	}
	r.reservations = append(r.reservations, l)
	return l.Addr().(*net.TCPAddr).Port, nil
}

func (r *record) rewriteSite(site discovery.Site, domain string, used map[string]bool) (edit, error) {
	path, e := realPath(site.Source.File)
	if e != nil {
		return edit{}, e
	}
	f, ok := r.Original[path]
	if !ok {
		return edit{}, errors.New("站点源文件不在本次配置快照内")
	}
	nodes, e := discovery.ParseNginxDocument(f.Content)
	if e != nil {
		return edit{}, e
	}
	var server *node
	walk(nodes, func(n node) {
		if n.Name == "server" && n.Line == site.Source.Line && len(n.Children) > 0 {
			if server == nil {
				v := n
				server = &v
			} else {
				server = &node{}
			}
		}
	})
	if server == nil || len(server.Children) == 0 {
		return edit{}, errors.New("无法唯一定位 server 块（同一行多个块需先分行）")
	}
	if r.Plan.Observation == "nginx-log" {
		return r.rewriteLogSite(*server, site, domain, used, f.Content)
	}
	key := fmt.Sprintf("%s:%d", path, server.Start)
	if used[key] {
		return edit{}, errors.New("重复的配置块")
	}
	used[key] = true
	expanded, e := r.expanded(server.Children, 0)
	if e != nil {
		return edit{}, e
	}
	var unsafe string
	walk(expanded, func(n node) {
		for _, arg := range n.Args {
			for _, v := range []string{"$server_port", "$server_addr", "$server_name", "$ssl_client_", "$proxy_protocol_"} {
				if strings.Contains(arg, v) {
					unsafe = v
				}
			}
		}
		if n.Name == "real_ip_header" || n.Name == "set_real_ip_from" || n.Name == "real_ip_recursive" || n.Name == "ssl" {
			unsafe = n.Name
		}
		if n.Name == "server_name_in_redirect" && len(n.Args) > 0 && n.Args[0] == "on" {
			unsafe = n.Name
		}
		if n.Name == "ssl_verify_client" && len(n.Args) > 0 && n.Args[0] != "off" {
			unsafe = "客户端证书认证"
		}
	})
	if unsafe != "" {
		return edit{}, fmt.Errorf("该网站使用 %s，自动接入无法保持原语义，请使用手动接入", unsafe)
	}
	var listens, names []node
	for _, n := range server.Children {
		if n.Name == "listen" {
			listens = append(listens, n)
		}
		if n.Name == "server_name" {
			names = append(names, n)
		}
		if n.Name == "include" { // listen/name supplied by a snippet cannot be edited independently.
			parts, e := r.expanded([]node{n}, 0)
			if e != nil {
				return edit{}, e
			}
			for _, p := range parts {
				if p.Name == "listen" || p.Name == "server_name" {
					return edit{}, errors.New("监听或域名位于共享 include 中，请先使用独立 server 块")
				}
			}
		}
	}
	if len(listens) == 0 {
		return edit{}, errors.New("请显式配置 listen 后重新检测")
	}
	ipScope := r.Plan.Scope == "ip"
	var remaining []string
	found := false
	for _, n := range names {
		for _, name := range n.Args {
			if normalized(name) == domain {
				found = true
			} else {
				remaining = append(remaining, name)
			}
		}
	}
	if !ipScope && !found {
		return edit{}, errors.New("域名不在所选 server_name 中")
	}
	if ipScope {
		for _, name := range remaining {
			if name != "_" && name != "" {
				return edit{}, errors.New("IP 默认入口仍含其他域名，不能整体接管")
			}
		}
	}
	cleanID := strings.ReplaceAll(r.Plan.ID, "-", "")
	upstreamName := "firebreak_edge_" + cleanID
	listenHasHTTP2 := false
	for _, l := range listens {
		for _, arg := range l.Args[1:] {
			if arg == "http2" {
				listenHasHTTP2 = true
			}
		}
	}
	hasGRPCPass := false
	walk(expanded, func(n node) {
		if n.Name == "grpc_pass" {
			hasGRPCPass = true
		} else if n.Name == "http2" && len(n.Args) > 0 && strings.EqualFold(n.Args[0], "on") {
			listenHasHTTP2 = true
		}
	})
	grpcUpstreamName := upstreamName + "_grpc"
	var front strings.Builder
	const upstreamConfig = "\n# Firebreak edge upstream %s\nupstream %s {\nserver 127.0.0.1:%d;\nkeepalive 64;\nkeepalive_requests 10000;\nkeepalive_timeout 55s;\n}\n"
	upstreams := []string{upstreamName}
	if hasGRPCPass {
		upstreams = append(upstreams, grpcUpstreamName)
	}
	for _, name := range upstreams {
		// A domain may have separate HTTP and HTTPS server blocks, potentially
		// in different files. Each Edge upstream is declared once per plan.
		key := "upstream:" + name
		if !used[key] {
			used[key] = true
			front.WriteString(fmt.Sprintf(upstreamConfig, r.Plan.ID, name, r.Plan.EdgePort))
		}
	}
	front.WriteString("\n# Firebreak domain entry " + r.Plan.ID + "\nserver {\nset $firebreak_entry_id " + quote(r.Plan.ID) + ";\n")
	front.WriteString("server_name " + quote(domain) + ";\n")
	front.WriteString("set $firebreak_conn \"\";\nif ($http_upgrade != \"\") {\nset $firebreak_conn \"upgrade\";\n}\n")
	for _, n := range expanded {
		if strings.HasPrefix(n.Name, "ssl_") || strings.HasPrefix(n.Name, "http3") || strings.HasPrefix(n.Name, "quic_") || n.Name == "http2" || n.Name == "client_max_body_size" || n.Name == "client_body_timeout" || n.Name == "large_client_header_buffers" || n.Name == "underscores_in_headers" || n.Name == "ignore_invalid_headers" {
			if len(n.Children) > 0 {
				return edit{}, errors.New("特殊 TLS 配置需手动处理")
			}
			front.WriteString(directiveText(n))
		}
	}
	if hasGRPCPass {
		front.WriteString("error_page 418 = @firebreak_grpc;\n")
	}
	backendByTLS := map[bool]int{}
	var origins []string
	for _, listen := range listens {
		if len(listen.Args) == 0 {
			return edit{}, errors.New("listen 参数不完整")
		}
		for _, arg := range listen.Args {
			if arg == "proxy_protocol" || strings.HasPrefix(arg, "unix:") {
				return edit{}, errors.New("PROXY protocol 和 Unix 入口需要手动接入")
			}
		}
		var binding *discovery.Binding
		for _, b := range site.Bindings {
			if b.Source.Line == listen.Line {
				copy := b
				binding = &copy
				break
			}
		}
		if binding == nil || binding.Port == 0 || (binding.Transport != "tcp" && binding.Transport != "udp") {
			return edit{}, errors.New("监听配置无法确定")
		}
		port, exists := backendByTLS[binding.TLS]
		if !exists {
			port, e = r.port()
			if e != nil {
				return edit{}, e
			}
			backendByTLS[binding.TLS] = port
			var modifications []edit
			for _, n := range listens {
				modifications = append(modifications, edit{n.Start - server.Start, n.End - server.Start, ""})
			}
			for _, n := range names {
				modifications = append(modifications, edit{n.Start - server.Start, n.End - server.Start, ""})
			}
			original, e := replace(f.Content[server.Start:server.End], modifications)
			if e != nil {
				return edit{}, e
			}
			brace := strings.Index(original, "{")
			suffix := ""
			if binding.TLS {
				suffix = " ssl"
			}
			if listenHasHTTP2 && hasDirectiveInServer(expanded, "http2") == false {
				suffix += " http2"
			}
			injection := fmt.Sprintf("\n# Firebreak preserved origin\nset $firebreak_origin_id %s;\nlisten 127.0.0.1:%d%s;\nserver_name %s;\nset_real_ip_from 127.0.0.1;\nreal_ip_header X-Firebreak-Real-IP;\nreal_ip_recursive off;\n", quote(r.Plan.ID), port, suffix, quote(domain))
			original = original[:brace+1] + injection + original[brace+1:]
			origins = append(origins, original)
			for _, t := range site.TLSConfigurations {
				for _, c := range t.Certificates {
					if c.Certificate != "" {
						r.Certs[port] = append(r.Certs[port], c.Certificate)
					}
				}
			}
		}
		args := make([]string, 0, len(listen.Args))
		for _, arg := range listen.Args {
			if ipScope || (arg != "default" && arg != "default_server" && arg != "reuseport") {
				args = append(args, arg)
			}
		}
		front.WriteString(directiveText(node{Name: "listen", Args: args}))
		r.Plan.Entries = append(r.Plan.Entries, Entry{Address: binding.Address, Port: binding.Port, TLS: binding.TLS, Transport: binding.Transport, BackendPort: port})
	}
	shadowFallback := ""
	if r.shadow {
		// Retry only a connection which never sent request bytes. Replaying a
		// POST after the origin may have processed it would duplicate side effects.
		front.WriteString("error_page 502 504 = @firebreak_shadow_origin;\n")
		shadowFallback = fmt.Sprintf(`location @firebreak_shadow_origin {
if ($upstream_bytes_sent !~ "^(0|-)$") { return 502; }
set $firebreak_shadow_port %d;
if ($scheme = https) { set $firebreak_shadow_port %d; }
proxy_pass $scheme://127.0.0.1:$firebreak_shadow_port;
proxy_http_version 1.1;
proxy_set_header Host $http_host;
proxy_set_header X-Firebreak-Real-IP $remote_addr;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $http_connection;
proxy_ssl_server_name on;
proxy_ssl_name $host;
proxy_buffering off;
}
`, backendByTLS[false], backendByTLS[true])
	}
	grpcBlock := ""
	grpcCheck := ""
	if hasGRPCPass {
		grpcCheck = "if ($content_type ~* \"^application/grpc([+;[:space:]]|$)\") { return 418; }\n"
		grpcFallback := ""
		if r.shadow {
			grpcFallback = `
grpc_connect_timeout 1s;
grpc_next_upstream off;
recursive_error_pages on;
error_page 502 504 = @firebreak_shadow_grpc_origin;`
			shadowFallback += fmt.Sprintf(`location @firebreak_shadow_grpc_origin {
if ($upstream_bytes_sent !~ "^(0|-)$") { return 502; }
set $firebreak_shadow_grpc grpc://127.0.0.1:%d;
if ($scheme = https) { set $firebreak_shadow_grpc grpcs://127.0.0.1:%d; }
grpc_pass $firebreak_shadow_grpc;
grpc_set_header Host $http_host;
grpc_set_header X-Firebreak-Real-IP $remote_addr;
grpc_ssl_server_name on;
grpc_ssl_name $host;
grpc_read_timeout 300s;
grpc_send_timeout 300s;
}
`, backendByTLS[false], backendByTLS[true])
		}
		grpcBlock = fmt.Sprintf(`location @firebreak_grpc {
grpc_pass grpc://%s;
grpc_set_header Host $http_host;
grpc_set_header X-Firebreak-Real-IP $remote_addr;
grpc_set_header X-Firebreak-Entry "$scheme:$server_port";
grpc_set_header X-Firebreak-Proto $server_protocol;
grpc_read_timeout 300s;
grpc_send_timeout 300s;%s
}
`, grpcUpstreamName, grpcFallback)
	}
	front.WriteString(fmt.Sprintf(`location / {
%sproxy_pass http://%s;
proxy_http_version 1.1;
proxy_set_header Host $http_host;
proxy_set_header X-Firebreak-Real-IP $remote_addr;
proxy_set_header X-Firebreak-Entry "$scheme:$server_port";
proxy_set_header X-Firebreak-Proto $server_protocol;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $firebreak_conn;
proxy_request_buffering off;
proxy_buffering off;
proxy_read_timeout 300s;
proxy_send_timeout 300s;
proxy_intercept_errors off;
%s
}
%s%s
}
`, grpcCheck, upstreamName, func() string {
		if r.shadow {
			return "proxy_connect_timeout 1s;\nproxy_next_upstream off;"
		}
		return ""
	}(), grpcBlock, shadowFallback))
	var preserved string
	if !ipScope {
		fallback := len(remaining) == 0 || len(remaining) == 1 && remaining[0] == "_"
		if fallback {
			// Reserved, intentionally non-resolving name for the preserved default
			// server. This is not the website's public domain or an upstream.
			remaining = []string{"fb-" + strings.ReplaceAll(r.Plan.ID, "-", "")[:20] + ".invalid"}
		}
		var modifications []edit
		for i, n := range names {
			text := ""
			if i == 0 {
				text = directiveText(node{Name: "server_name", Args: remaining})
			}
			modifications = append(modifications, edit{n.Start - server.Start, n.End - server.Start, text})
		}
		preserved, e = replace(f.Content[server.Start:server.End], modifications)
		if e != nil {
			return edit{}, e
		}
		if fallback {
			brace := strings.Index(preserved, "{")
			preserved = preserved[:brace+1] + "\nset $firebreak_fallback_id " + quote(r.Plan.ID) + ";\n" + preserved[brace+1:]
		}
	}
	return edit{server.Start, server.End, preserved + "\n" + strings.Join(origins, "\n") + front.String()}, nil
}

func entryKey(e Entry) string {
	scheme := "http"
	if e.TLS {
		scheme = "https"
	}
	return scheme + ":" + strconv.Itoa(e.Port)
}

func hasDirectiveInServer(nodes []node, name string) bool {
	found := false
	walk(nodes, func(n node) {
		if n.Name == name {
			found = true
		}
	})
	return found
}
