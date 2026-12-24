package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/firebreak/discovery"
)

// mTLS sites must retain the original TLS connection and all $ssl_client_*
// semantics. Nginx asynchronously emits bounded metadata to a loopback UDP
// observer. This path never proxies, replays or modifies a business request.
func (r *record) rewriteLogSite(server node, site discovery.Site, domain string, used map[string]bool, content string) (edit, error) {
	key := fmt.Sprintf("%s:%d", site.Source.File, server.Start)
	if used[key] {
		return edit{}, errors.New("重复的网站块")
	}
	used[key] = true
	var names []node
	var remaining []string
	found := false
	for _, n := range server.Children {
		if n.Name == "server_name" {
			names = append(names, n)
			for _, name := range n.Args {
				if normalized(name) == domain {
					found = true
				} else {
					remaining = append(remaining, name)
				}
			}
		}
	}
	if !found {
		return edit{}, errors.New("域名不在客户端认证网站内")
	}
	for _, binding := range site.Bindings {
		if binding.Transport != "tcp" || binding.Port == 0 {
			return edit{}, errors.New("日志观察需要明确的 HTTP / HTTPS TCP 入口")
		}
		r.Plan.Entries = append(r.Plan.Entries, Entry{Address: binding.Address, Port: binding.Port, TLS: binding.TLS, BackendPort: binding.Port})
		for _, config := range site.TLSConfigurations {
			for _, cert := range config.Certificates {
				if cert.Certificate != "" {
					r.Certs[binding.Port] = append(r.Certs[binding.Port], cert.Certificate)
				}
			}
		}
	}
	original := content[server.Start:server.End]
	var edits []edit
	for i, n := range names {
		text := ""
		if i == 0 {
			text = directiveText(node{Name: "server_name", Args: []string{domain}})
		}
		edits = append(edits, edit{n.Start - server.Start, n.End - server.Start, text})
	}
	logging := fmt.Sprintf("access_log syslog:server=127.0.0.1:%d,nohostname,tag=firebreak %s;\n", r.Plan.EdgePort, r.logFormatName())
	inherited, err := r.inheritedAccessLog()
	if err != nil {
		return edit{}, err
	}
	// Preserve effective existing access logging, including an explicit off.
	// Where a location overrides inheritance, attach observation at that scope.
	var add func(node, bool)
	add = func(n node, root bool) {
		hasLog := false
		for _, child := range n.Children {
			if child.Name == "access_log" {
				hasLog = true
				if len(child.Args) == 1 && child.Args[0] == "off" {
					edits = append(edits, edit{child.Start - server.Start, child.End - server.Start, ""})
				}
			}
		}
		if root || hasLog {
			brace := strings.Index(content[n.Start:n.End], "{")
			if brace >= 0 {
				at := n.Start + brace + 1 - server.Start
				text := "\n" + logging
				if root && !hasLog {
					text += inherited
				}
				edits = append(edits, edit{at, at, text})
			}
		}
		for _, child := range n.Children {
			if child.Name == "location" || child.Name == "if" {
				add(child, false)
			}
		}
	}
	add(server, true)
	// replace normally rejects zero-width edits; merge insertions directly into
	// adjacent text spans without changing the parser's original byte offsets.
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	copy := original
	previous := len(copy)
	for _, e := range edits {
		if e.start < 0 || e.end > previous || e.start > e.end {
			return edit{}, errors.New("日志配置修改范围重叠")
		}
		copy = copy[:e.start] + e.text + copy[e.end:]
		previous = e.start
	}
	brace := strings.Index(copy, "{")
	copy = copy[:brace+1] + "\nset $firebreak_entry_id " + quote(r.Plan.ID) + ";\n" + copy[brace+1:]
	preserved := ""
	if len(remaining) > 0 {
		var changes []edit
		for i, n := range names {
			text := ""
			if i == 0 {
				text = directiveText(node{Name: "server_name", Args: remaining})
			}
			changes = append(changes, edit{n.Start - server.Start, n.End - server.Start, text})
		}
		var err error
		preserved, err = replace(original, changes)
		if err != nil {
			return edit{}, err
		}
	}
	return edit{server.Start, server.End, preserved + "\n" + copy}, nil
}

func (r *record) inheritedAccessLog() (string, error) {
	nodes, err := discovery.ParseNginxDocument(r.Original[r.Root].Content)
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		if n.Name != "http" {
			continue
		}
		children, err := r.expanded(n.Children, 0)
		if err != nil {
			return "", err
		}
		var result strings.Builder
		seen := false
		for _, child := range children {
			if child.Name == "access_log" {
				seen = true
				if len(child.Args) == 1 && child.Args[0] == "off" {
					continue
				}
				result.WriteString(directiveText(child))
			}
		}
		if !seen {
			return "", errors.New("请显式配置 http access_log 后再接入客户端认证网站，以保留业务日志策略")
		}
		return result.String(), nil
	}
	return "", errors.New("未找到 HTTP 日志策略")
}
func (r *record) logFormatName() string { return "firebreak_" + strings.ReplaceAll(r.Plan.ID, "-", "") }
func (r *record) addLogFormat() error {
	content := r.Original[r.Root].Content
	if candidate, ok := r.Candidate[r.Root]; ok {
		content = candidate
	}
	nodes, err := discovery.ParseNginxDocument(content)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if n.Name != "http" {
			continue
		}
		brace := strings.Index(content[n.Start:n.End], "{")
		if brace < 0 {
			continue
		}
		at := n.Start + brace + 1
		format := fmt.Sprintf(`
# Firebreak metadata observation %s; no request body is logged.
log_format %s escape=json '{"token":"%s","entry":"$scheme:$server_port","host":"$host","ip":"$remote_addr","method":"$request_method","status":$status,"ua":"$http_user_agent","uri":"$request_uri"}';
`, r.Plan.ID, r.logFormatName(), r.LogToken)
		content = content[:at] + format + content[at:]
		r.Candidate[r.Root] = content
		for i := range r.Plan.Files {
			if r.Plan.Files[i].Path == r.Root {
				r.Plan.Files[i].Content = content
				return nil
			}
		}
		r.Plan.Files = append(r.Plan.Files, File{Path: r.Root, Content: content})
		return nil
	}
	return errors.New("Nginx http 配置块未找到")
}
func (m *Manager) startLogObserver(r *record) error {
	if r.Plan.Observation != "nginx-log" || !r.observe.Load() || r.LogToken == "" {
		return errors.New("客户端证书网站只允许不可拦截的日志观察")
	}
	if r.logSocket != nil {
		return nil
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: r.Plan.EdgePort})
	if err != nil {
		return err
	}
	_ = socket.SetReadBuffer(256 << 10)
	r.logSocket = socket
	go func() {
		buffer := make([]byte, 8192)
		for {
			n, _, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			start := strings.IndexByte(string(buffer[:n]), '{')
			if start < 0 {
				continue
			}
			event, complete := decodeLogMetadata(buffer[start:n])
			if event.Token != r.LogToken || normalized(event.Host) != r.Plan.Domain {
				continue
			}
			if event.Status < 100 || event.Status > 599 {
				event.Status = 0
				complete = false
			}
			if event.URI == "/.firebreak/"+r.Plan.ID+"/probe" {
				r.logProbes.Store(event.Entry, time.Now())
				continue
			}
			u, err := url.ParseRequestURI(event.URI)
			inspect := err == nil && len(event.URI) <= 2048
			if !inspect {
				u = &url.URL{Path: "/"}
				complete = false
			}
			if len(event.UA) > 1024 {
				event.UA = event.UA[:1024]
				complete = false
			}
			if net.ParseIP(event.IP) == nil {
				event.IP = ""
				complete = false
			}
			if !complete {
				r.logTruncated.Add(1)
			}
			request := &http.Request{Method: event.Method, URL: u, Host: event.Host, Header: make(http.Header), RemoteAddr: net.JoinHostPort(event.IP, "0")}
			request.Header.Set("User-Agent", event.UA)
			request.Header.Set("X-Firebreak-Real-IP", event.IP)
			r.requests.Add(1)
			if m.opts.LocalAccess != nil {
				m.opts.LocalAccess(r.Plan.Domain, event.IP)
			}
			if inspect && m.opts.Protection != nil {
				method := request.Method
				clientIP := event.IP
				now := time.Now().UTC()
				_, _, denyID := m.opts.Protection.MatchAccess(clientIP, event.Host, method, event.URI, now)
				m.opts.Protection.RecordBlacklist(denyID, true, now)
				m.opts.Protection.BeginObservationDetailed(request, nil)()
			}
		}
	}()
	return nil
}

type logMetadata struct {
	Token, Entry, Host, IP, Method, URI, UA string
	Status                                  int
}

// Nginx syslog can truncate a very long URI or User-Agent. Keep already decoded
// identity/status fields, so metadata limits never discard a request counter.
// Missing status stays explicitly unknown; incomplete paths are not inspected.
func decodeLogMetadata(raw []byte) (logMetadata, bool) {
	var event logMetadata
	if json.Unmarshal(raw, &event) == nil {
		return event, true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return event, false
	}
	event = logMetadata{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			break
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			break
		}
		switch key {
		case "token":
			_ = json.Unmarshal(value, &event.Token)
		case "entry":
			_ = json.Unmarshal(value, &event.Entry)
		case "host":
			_ = json.Unmarshal(value, &event.Host)
		case "ip":
			_ = json.Unmarshal(value, &event.IP)
		case "method":
			_ = json.Unmarshal(value, &event.Method)
		case "uri":
			_ = json.Unmarshal(value, &event.URI)
		case "ua":
			_ = json.Unmarshal(value, &event.UA)
		case "status":
			_ = json.Unmarshal(value, &event.Status)
		}
	}
	return event, false
}
func (m *Manager) verifyLogObserver(ctx context.Context, r *record) error {
	started := time.Now()
	deadline := started.Add(6 * time.Second)
	consecutive := 0
	for time.Now().Before(deadline) {
		roundStarted := time.Now()
		for _, entry := range r.Plan.Entries {
			scheme, address := "http", entry.Address
			if entry.TLS {
				scheme = "https"
			}
			if address == "0.0.0.0" || address == "*" || address == "" {
				address = "127.0.0.1"
			}
			if address == "::" {
				address = "::1"
			}
			transport, err := r.transport(entry.Port)
			if err != nil {
				return err
			}
			client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			request, _ := http.NewRequestWithContext(ctx, "GET", scheme+"://"+net.JoinHostPort(address, strconv.Itoa(entry.Port))+"/.firebreak/"+r.Plan.ID+"/probe", nil)
			request.Host = r.Plan.Domain
			response, err := client.Do(request)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				_ = response.Body.Close()
			}
			transport.CloseIdleConnections()
			if err != nil {
				return err
			}
		}
		// Nginx reload is asynchronous. One successful request may reach a new
		// worker while an older worker still accepts connections. Wait for the
		// asynchronous datagrams, then require fresh reports for every entry on
		// consecutive rounds; never reuse a previous round's acknowledgement.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		all := len(r.Plan.Entries) > 0
		for _, entry := range r.Plan.Entries {
			seen, ok := r.logProbes.Load(entryKey(entry))
			if !ok || seen.(time.Time).Before(roundStarted) {
				all = false
			}
		}
		if all {
			consecutive++
			if consecutive >= 3 {
				return nil
			}
		} else {
			consecutive = 0
		}
	}
	return errors.New("尚未收到全部 HTTP / HTTPS 入口的本机观察日志")
}
