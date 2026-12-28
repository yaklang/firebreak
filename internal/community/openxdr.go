package community

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/mattn/go-sqlite3"
	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/policy"
)

// Only this projection crosses the export queue. In particular, never retain
// a Sample, a semantic packet or a trap report in the exporter.
type xdrHit struct {
	uid, site, ip, method, path                        string
	engine, rule, label, action, tier, suggested, risk string
	stamp                                              int64
	severity                                           int
}

type xdrExport struct {
	db                      *sql.DB
	endpoint, token, device string
	client                  *http.Client
	in                      chan xdrHit
	dropped                 atomic.Uint64
	flushed                 atomic.Int64
	mu                      sync.Mutex
	lastSuccess             time.Time
	lastError               string
}

var xdrHostname = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}$`)

func xdrBase() (string, error) {
	base := os.Getenv("FIREBREAK_OPENXDR_URL")
	if base == "" {
		return "", nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(base, "#") {
		return "", errors.New("invalid FIREBREAK_OPENXDR_URL")
	}
	local := net.ParseIP(u.Hostname()).IsLoopback() || strings.EqualFold(u.Hostname(), "localhost")
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("OpenXDR requires HTTPS except on loopback")
	}
	return strings.TrimRight(base, "/") + "/api/integration/v1", nil
}

func xdrToken(name string) (string, error) {
	token := os.Getenv(name)
	if file := os.Getenv(name + "_FILE"); file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", errors.New("cannot read " + name + "_FILE")
		}
		token = string(b)
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", errors.New("missing or invalid " + name)
	}
	return token, nil
}

func xdrClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func openXDR(root string) (*xdrExport, error) {
	base, err := xdrBase()
	if err != nil || base == "" {
		return nil, err
	}
	if os.Getenv("FIREBREAK_OPENXDR_TOKEN") == "" && os.Getenv("FIREBREAK_OPENXDR_TOKEN_FILE") == "" && os.Getenv("FIREBREAK_OPENXDR_DEVICE") == "" {
		return nil, nil
	}
	device := os.Getenv("FIREBREAK_OPENXDR_DEVICE")
	if net.ParseIP(device) == nil && !xdrHostname.MatchString(device) {
		return nil, errors.New("FIREBREAK_OPENXDR_DEVICE must be the origin hostname or IP")
	}
	token, err := xdrToken("FIREBREAK_OPENXDR_TOKEN")
	if err != nil {
		return nil, err
	}

	db, err := openOutbox(filepath.Join(root, "openxdr.sqlite3"))
	if err != nil {
		return nil, err
	}
	return &xdrExport{
		db: db, endpoint: base + "/events",
		token: token, device: device, in: make(chan xdrHit, 1024),
		client: xdrClient(),
	}, nil
}

// The outbox is only a queue. A damaged one is set aside, so that it can
// never keep the protected site offline.
func openOutbox(path string) (*sql.DB, error) {
	db, err := openOutboxFile(path)
	var damage sqlite3.Error
	if !errors.As(err, &damage) || damage.Code != sqlite3.ErrCorrupt && damage.Code != sqlite3.ErrNotADB {
		return db, err
	}
	aside := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	log.Printf("OpenXDR: damaged outbox moved to %s, its findings were not sent", aside)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(path+suffix, aside+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return openOutboxFile(path)
}

func openOutboxFile(path string) (*sql.DB, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite3", (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()+"?_journal_mode=WAL&_synchronous=FULL&_busy_timeout=2500")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var health string
	if err = db.QueryRow("PRAGMA quick_check(1)").Scan(&health); err == nil && health != "ok" {
		err = sqlite3.Error{Code: sqlite3.ErrCorrupt}
	}
	if err == nil {
		_, err = db.Exec(xdrSchema)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func (x *xdrExport) status() map[string]any {
	var pending int
	if err := x.db.QueryRow("SELECT count(*) FROM outbox").Scan(&pending); err != nil {
		pending = -1
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return map[string]any{"pending": pending, "dropped": x.dropped.Load(), "lastSuccess": x.lastSuccess, "lastError": x.lastError}
}

// Use local diagnostics only. Remote bodies and network errors can echo credentials.
func (x *xdrExport) report(message string) {
	x.mu.Lock()
	x.lastError = message
	x.mu.Unlock()
	log.Printf("OpenXDR: %s", message)
}

func (x *xdrExport) enqueue(h xdrHit) {
	select {
	case x.in <- h:
	default:
		x.dropped.Add(1)
	}
}

func (x *xdrExport) detect(s policy.Sample, engine string, e contracts.Event) {
	r := e.Result
	h := xdrHit{uid: e.ID, stamp: e.Time.UnixMilli(), site: s.Host, ip: s.IP, method: s.Method, path: s.Path,
		engine: engine, rule: r.Evidence.Rule, action: r.Action, risk: r.Evidence.Severity, suggested: r.Suggested}
	if r.Semantic != nil {
		h.tier, h.label = r.Semantic.Tier, r.Semantic.ClassCN
		if h.rule == "" {
			h.rule = h.label
		}
	}
	x.enqueue(h)
}

func (x *xdrExport) capture(c *trapCapture) {
	severity := 1
	if c.Important {
		severity = 3
	}
	action := c.Disposition
	if action == "" {
		action = "isolated"
	}
	x.enqueue(xdrHit{uid: c.ID, stamp: c.Time, site: c.Site, ip: c.IP, method: c.Method, path: c.Path,
		engine: "honeypot", rule: c.Kind, action: action, severity: severity})
}

func (h xdrHit) level() int {
	if h.severity != 0 {
		return h.severity
	}
	switch h.action {
	case "block", "blocked", "ban_ip", "rate_limit", "sanitize":
		return 2
	case "observe":
		tier, _, _ := strings.Cut(h.tier, "_")
		if tier == "T3" || tier == "T4" || h.tier == "" && h.suggested == "block" && (h.risk == "high" || h.risk == "critical") {
			return 4
		}
	}
	return 3
}

// One-time codes follow these segments, possibly after a user ID.
var xdrCode = regexp.MustCompile(`(?i)(/(?:reset|activate)/).*`)

func xdrPath(path string) string {
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	if !strings.HasPrefix(path, "/") || strings.IndexFunc(path, unicode.IsControl) >= 0 || strings.Contains(path, "%") {
		return "/…"
	}
	return xdrCode.ReplaceAllString(safeTrail(path), "${1}…")
}

// A honeypot moved from an old version reports the Host header as sent.
func xdrSite(host string) string {
	if site := siteName(host); net.ParseIP(site) != nil || xdrHostname.MatchString(site) {
		return site
	}
	return "-"
}

func (h xdrHit) finding(device string, end, count int64) ([]byte, error) {
	host := map[string]any{"type_id": 0}
	if ip := canonicalIP(device); ip != "" {
		host["ip"] = ip
	} else {
		host["hostname"] = device
	}
	title := "FireBreak WAF: " + h.rule
	message := fmt.Sprintf("count=%d action=%s site=%s", count, h.action, h.site)
	if h.engine != "intel" {
		message += " " + h.method + " " + h.path
	}
	if h.engine == "intel" {
		title = "FireBreak IP intelligence: " + h.rule
	} else if h.engine == "honeypot" {
		title = "FireBreak honeypot: " + h.rule
	} else if h.label != "" && h.label != h.rule {
		title = fmt.Sprintf("FireBreak WAF: %s (%s)", h.label, h.rule)
	}
	event := map[string]any{
		"metadata":  map[string]any{"uid": h.uid, "version": "1.10.0", "product": map[string]string{"name": "FireBreak"}},
		"class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
		"time": h.stamp, "end_time": end, "severity_id": h.severity, "is_alert": h.severity > 1,
		"finding_info": map[string]any{"uid": h.uid, "title": title, "analytic": map[string]any{"uid": h.engine + ":" + h.rule, "type_id": 1}},
		"device":       host, "message": message,
	}
	if h.ip != "" {
		event["evidences"] = []any{map[string]any{"src_endpoint": map[string]string{"ip": h.ip}}}
	}
	return json.Marshal(event)
}
