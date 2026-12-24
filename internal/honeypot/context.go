package honeypot

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	logSecretHeaderPattern = regexp.MustCompile(`(?i)\b(authorization|cookie)\s*[:=][^\r\n]*`)
	logSecretPattern       = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token)\s*[:=]\s*[^&\s,;]+`)
)

func redactLogMessage(message string) string {
	message = logSecretHeaderPattern.ReplaceAllString(message, "$1=***")
	return logSecretPattern.ReplaceAllString(message, "$1=***")
}

// EntryContext is passed to honeypotEntry. It intentionally exposes only the
// content-building primitives: no request body, no network and no filesystem.
type EntryContext struct {
	pkg      *Package
	token    string
	tokenURL string
	ip       string
	ua       string
	referer  string
	site     string
	ruleID   string
	edgeID   string
	vulnType string
	logf     func(level, message string)
}

func NewEntryContext(pkg *Package, binding Binding, token, tokenURL, ip, ua, referer, site, edgeID string) *EntryContext {
	return &EntryContext{
		pkg: pkg, token: token, tokenURL: tokenURL, ip: ip, ua: ua, referer: referer,
		site: site, ruleID: binding.ID, edgeID: edgeID, vulnType: pkg.Meta.Vulnerability.Type,
	}
}

func (c *EntryContext) Token() string             { return c.token }
func (c *EntryContext) TokenHash() string         { return TokenHash(c.token) }
func (c *EntryContext) TokenURL() string          { return c.tokenURL }
func (c *EntryContext) IP() string                { return c.ip }
func (c *EntryContext) UA() string                { return c.ua }
func (c *EntryContext) Referer() string           { return c.referer }
func (c *EntryContext) Site() string              { return c.site }
func (c *EntryContext) RuleID() string            { return c.ruleID }
func (c *EntryContext) EdgeID() string            { return c.edgeID }
func (c *EntryContext) VulnerabilityType() string { return c.vulnType }
func (c *EntryContext) Now() int64                { return time.Now().UTC().Unix() }

func (c *EntryContext) Log(level, message string) {
	if c.logf != nil {
		c.logf(level, redactLogMessage(redactToken(message, c.token)))
	}
}

func (c *EntryContext) Asset(name string) string {
	if c.pkg == nil {
		return ""
	}
	data, ok := c.pkg.Asset(name)
	if !ok {
		return ""
	}
	return string(data)
}

func (c *EntryContext) AssetBase64(name string) string {
	if c.pkg == nil {
		return ""
	}
	data, ok := c.pkg.Asset(name)
	if !ok {
		return ""
	}
	return base64.StdEncoding.EncodeToString(data)
}

func (c *EntryContext) RandStr(n int) string {
	if n <= 0 || n > 128 {
		n = 16
	}
	return randomAlpha(n)
}

func (c *EntryContext) UUID() string { return newSessionID() }

// EventInfo is a bounded local observation used by ctx.QueryIP and
// ctx.QueryRecent. It never contains credentials, cookies or raw tokens.
type EventInfo struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Rule       string    `json:"rule,omitempty"`
	Path       string    `json:"path,omitempty"`
	IP         string    `json:"ip,omitempty"`
	UA         string    `json:"ua,omitempty"`
	SessionID  string    `json:"sessionId,omitempty"`
	ReportKind string    `json:"reportKind,omitempty"`
	// TokenURL is retained only in the local Edge event index for development.
	// It never enters CaptureEvent or the Core delivery payload.
	TokenURL string `json:"tokenUrl,omitempty"`
}

type EventIndex struct {
	mu     sync.Mutex
	events []EventInfo
	max    int
	window time.Duration
	hits   uint64
}

func NewEventIndex(maxEvents int) *EventIndex {
	if maxEvents <= 0 {
		maxEvents = 4096
	}
	return &EventIndex{max: maxEvents, window: 30 * time.Minute}
}

func (i *EventIndex) Add(event EventInfo) {
	if i == nil {
		return
	}
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if event.Kind == "hit" {
		i.hits++
	}
	i.events = append(i.events, event)
	if len(i.events) > i.max {
		i.events = append([]EventInfo(nil), i.events[len(i.events)-i.max:]...)
	}
}

// Hits returns a monotonic count of router hits, independent of the bounded
// event ring. Local probes use it to prove a body-only token did not trigger.
func (i *EventIndex) Hits() uint64 {
	if i == nil {
		return 0
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.hits
}

// Len returns the number of locally retained events.
func (i *EventIndex) Len() int {
	if i == nil {
		return 0
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.events)
}

// Snapshot returns up to limit newest events, newest first.
func (i *EventIndex) Snapshot(limit int) []EventInfo {
	if i == nil {
		return nil
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]EventInfo, 0, limit)
	for index := len(i.events) - 1; index >= 0 && len(out) < limit; index-- {
		out = append(out, i.events[index])
	}
	return out
}

func (i *EventIndex) QueryIP(ip string, limit int) []EventInfo {
	return i.query(limit, func(event EventInfo) bool { return event.IP == ip })
}

func (i *EventIndex) QuerySession(sessionID string, limit int) []EventInfo {
	return i.query(limit, func(event EventInfo) bool { return event.SessionID == sessionID })
}

func (i *EventIndex) query(limit int, match func(EventInfo) bool) []EventInfo {
	if i == nil {
		return nil
	}
	if limit <= 0 || limit > 50 {
		limit = 50
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]EventInfo, 0, limit)
	cutoff := time.Now().UTC().Add(-i.window)
	for index := len(i.events) - 1; index >= 0 && len(out) < limit; index-- {
		if i.events[index].At.Before(cutoff) {
			break
		}
		if match(i.events[index]) {
			event := i.events[index]
			// Scripts may query other sessions; never expose another session's
			// raw token URL through ctx.QueryIP/QuerySession.
			event.TokenURL = ""
			out = append(out, event)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].At.After(out[b].At) })
	return out
}

// RouterContext is passed to honeypotRouter. It gives the script the current
// attack context and bounded local correlation channels.
type RouterContext struct {
	pkg        *Package
	meta       Meta
	binding    Binding
	session    *Session
	request    *http.Request
	store      *Store
	events     *EventIndex
	token      string
	tokenURL   string
	subpath    string
	source     string
	headerName string
	decoyID    string
	ip         string
	edgeID     string
	logf       func(level, message string)
}

func NewRouterContext(pkg *Package, binding Binding, session *Session, request *http.Request, store *Store, events *EventIndex, token, tokenURL, subpath, source, headerName, ip, edgeID string) *RouterContext {
	return &RouterContext{
		pkg: pkg, meta: pkg.Meta, binding: binding, session: session, request: request,
		store: store, events: events, token: token, tokenURL: tokenURL, subpath: subpath,
		source: source, headerName: headerName, ip: ip, edgeID: edgeID,
	}
}

func (c *RouterContext) SetLogf(logf func(level, message string)) { c.logf = logf }
func (c *RouterContext) SetDecoyID(id string)                     { c.decoyID = id }
func (c *RouterContext) Token() string                            { return c.token }
func (c *RouterContext) TokenHash() string                        { return TokenHash(c.token) }
func (c *RouterContext) TokenURL() string                         { return c.tokenURL }
func (c *RouterContext) SessionID() string                        { return c.session.ID }
func (c *RouterContext) IP() string                               { return c.ip }
func (c *RouterContext) PrimaryIP() string                        { return c.session.PrimaryIP }
func (c *RouterContext) CrossIP() bool                            { return c.session.CrossIP }
func (c *RouterContext) ObservedIPCount() int                     { return len(c.session.ObservedIPs) }
func (c *RouterContext) MergeLimit() int                          { return c.session.MergeLimit }
func (c *RouterContext) MergedSessionCount() int                  { return c.session.MergedSessions }
func (c *RouterContext) MergeOverflow() bool                      { return c.session.MergeOverflow }
func (c *RouterContext) Method() string                           { return c.request.Method }
func (c *RouterContext) Path() string                             { return c.request.URL.Path }
func (c *RouterContext) Host() string                             { return c.request.Host }
func (c *RouterContext) Source() string                           { return c.source }
func (c *RouterContext) Subpath() string                          { return c.subpath }
func (c *RouterContext) DecoyID() string                          { return c.decoyID }
func (c *RouterContext) VulnerabilityType() string                { return c.meta.Vulnerability.Type }
func (c *RouterContext) EdgeID() string                           { return c.edgeID }

func (c *RouterContext) UA() string {
	return c.request.Header.Get("User-Agent")
}

func (c *RouterContext) Referer() string {
	return c.request.Header.Get("Referer")
}

func (c *RouterContext) IPs() []string {
	limit := c.session.MergeLimit
	if limit <= 0 || limit > maxObservedIPs {
		limit = maxObservedIPs
	}
	out := make([]string, 0, minInt(limit, len(c.session.ObservedIPs)))
	for index, stat := range c.session.ObservedIPs {
		if index >= limit {
			break
		}
		out = append(out, stat.IP)
	}
	return out
}

func (c *RouterContext) Header(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if !c.headerAllowed(lower) {
		return ""
	}
	return c.request.Header.Get(name)
}

func (c *RouterContext) Headers() map[string]string {
	out := make(map[string]string)
	for name, values := range c.request.Header {
		lower := strings.ToLower(name)
		if !c.headerAllowed(lower) || len(values) == 0 {
			continue
		}
		out[lower] = values[0]
	}
	return out
}

func (c *RouterContext) headerAllowed(lower string) bool {
	switch lower {
	case "", "cookie", "authorization", "proxy-authorization", "set-cookie":
		return false
	case "user-agent", "referer":
		return true
	}
	for _, name := range c.meta.Capture.Headers {
		if strings.EqualFold(strings.TrimSpace(name), lower) {
			return true
		}
	}
	return false
}

func (c *RouterContext) Session(key string) string {
	if c.session.Step == nil {
		return ""
	}
	return c.session.Step[key]
}

func (c *RouterContext) SetSession(key, value string) {
	if c.store != nil {
		c.store.SetStep(c.session.ID, key, value)
	}
	if c.session.Step == nil {
		c.session.Step = map[string]string{}
	}
	c.session.Step[key] = value
}

func (c *RouterContext) RelatedSessions(limit int) []SessionInfo {
	if c.store == nil {
		return nil
	}
	return c.store.RelatedSessions(c.session.ID, limit)
}

func (c *RouterContext) QueryIP(ip string) []EventInfo {
	if c.events == nil {
		return nil
	}
	if ip == "" {
		ip = c.ip
	}
	return c.events.QueryIP(ip, 50)
}

func (c *RouterContext) QuerySession(id string) *SessionInfo {
	if c.store == nil {
		return nil
	}
	return c.store.QuerySession(id)
}

func (c *RouterContext) QueryRecent(limit int) []EventInfo {
	if c.events == nil {
		return nil
	}
	return c.events.QuerySession(c.session.ID, limit)
}

func (c *RouterContext) Now() int64 { return time.Now().UTC().Unix() }

func (c *RouterContext) Log(level, message string) {
	if c.logf != nil {
		c.logf(level, redactLogMessage(redactToken(message, c.token)))
	}
}

func (c *RouterContext) RandStr(n int) string {
	if n <= 0 || n > 128 {
		n = 16
	}
	return randomAlpha(n)
}

func (c *RouterContext) UUID() string { return newSessionID() }

func (c *RouterContext) Asset(name string) string {
	if c.pkg == nil {
		return ""
	}
	data, ok := c.pkg.Asset(name)
	if !ok {
		return ""
	}
	return string(data)
}

func (c *RouterContext) AssetBase64(name string) string {
	if c.pkg == nil {
		return ""
	}
	data, ok := c.pkg.Asset(name)
	if !ok {
		return ""
	}
	return base64.StdEncoding.EncodeToString(data)
}

func (c *RouterContext) Site() string {
	return c.session.Site
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Report is the normalized capture emitted by honeypotRouter through report().
type Report struct {
	Kind   string            `json:"kind"`
	Fields map[string]string `json:"fields,omitempty"`
	Notes  string            `json:"notes,omitempty"`
}

var reportKinds = map[string]bool{
	"credential":    true,
	"download":      true,
	"beacon":        true,
	"anomaly":       true,
	"custom":        true,
	"vpn_tunnel_up": true,
	"vpn_probe":     true,
}

// ParseReport converts a Yak map into a bounded Report. The host supplies the
// session/identity fields; the script only supplies the captured content.
func ParseReport(value map[string]any) (Report, error) {
	report := Report{Fields: map[string]string{}}
	if value == nil {
		return report, fmt.Errorf("report 必须是非空 map")
	}
	if kind, ok := value["kind"].(string); ok {
		report.Kind = strings.TrimSpace(kind)
	}
	if !reportKinds[report.Kind] {
		return report, fmt.Errorf("report.kind 必须是 credential/download/beacon/anomaly/custom/vpn_tunnel_up/vpn_probe")
	}
	if notes, ok := value["notes"].(string); ok {
		if len(notes) > 512 {
			return report, fmt.Errorf("report.notes 超过 512 字节")
		}
		report.Notes = notes
	}
	switch fields := value["fields"].(type) {
	case map[string]any:
		for key, raw := range fields {
			if err := addReportField(report.Fields, key, raw); err != nil {
				return report, err
			}
		}
	case map[string]string:
		for key, raw := range fields {
			if err := addReportField(report.Fields, key, raw); err != nil {
				return report, err
			}
		}
	}
	return report, nil
}

func addReportField(fields map[string]string, key string, raw any) error {
	if len(fields) >= 16 {
		return fmt.Errorf("report.fields 最多 16 项")
	}
	text, ok := scalarString(raw)
	if !ok {
		return nil
	}
	if len(key) > 64 || len(text) > 1024 {
		return fmt.Errorf("report.fields[%s] 过长", key)
	}
	fields[key] = text
	return nil
}

func scalarString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case []byte:
		return string(typed), true
	case int:
		return fmt.Sprintf("%d", typed), true
	case int64:
		return fmt.Sprintf("%d", typed), true
	case float64:
		return fmt.Sprintf("%v", typed), true
	case bool:
		if typed {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}
