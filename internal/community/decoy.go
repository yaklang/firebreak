package community

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
)

// A separate, local-only journal holds capture metadata. Shared events and
// AI summaries retain the existing anonymous contract.
type isolatedVisit struct {
	event   contracts.Event
	capture *trapCapture
}
type managedDecoys struct {
	xdr             *xdrExport
	scripts         atomic.Pointer[[]trapScript]
	packages        atomic.Pointer[[]trapPackage]
	trustDir        string
	responses       bool
	db              *sql.DB
	route           atomic.Pointer[routeSet]
	sessionKey      []byte
	ban             func(*routeSet, *trapCapture, *trapPolicy) string
	gate            sync.RWMutex
	events          chan isolatedVisit
	closed          bool
	stored, dropped atomic.Uint64
}

func (d *managedDecoys) init(db *sql.DB) error {
	d.db = db
	d.events = make(chan isolatedVisit, 256)
	var err error
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS decoy_events(seq INTEGER PRIMARY KEY,created INTEGER NOT NULL,data BLOB NOT NULL)"); err != nil {
		return err
	}
	d.sessionKey = []byte(secret())
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS trap_captures(
 seq INTEGER PRIMARY KEY AUTOINCREMENT,site TEXT NOT NULL,created INTEGER NOT NULL,ip TEXT NOT NULL, session TEXT NOT NULL, mount_path TEXT NOT NULL,path TEXT NOT NULL,kind TEXT NOT NULL,important INTEGER NOT NULL, data BLOB NOT NULL);
 CREATE INDEX IF NOT EXISTS trap_site ON trap_captures(site,seq DESC);
 CREATE INDEX IF NOT EXISTS trap_timeline ON trap_captures(site,session,seq DESC);`); err != nil {
		return err
	}
	if err = d.trim(time.Now()); err != nil {
		return err
	}
	if err = d.loadPackages(); err != nil {
		return err
	}
	if err = d.restore(); err != nil {
		return err
	}
	if err = d.loadTemplates(); err != nil {
		return err
	}
	return d.restorePackages()
}

func (d *managedDecoys) trim(now time.Time) error {
	cutoff := now.Add(-7 * 24 * time.Hour).Unix()
	_, err := d.db.Exec("DELETE FROM trap_captures WHERE created<?; DELETE FROM decoy_events WHERE created<?", cutoff, cutoff)
	return err
}
func (d *managedDecoys) manual(c contracts.Policy, ip string, w http.ResponseWriter, r *http.Request) bool {
	if d.serve(manualKey(c), ip, w, r) {
		return true
	}
	if c.Mode == contracts.Honeypot && d.landing(manualKey(c), ip, w, r) {
		return true
	}
	if c.Mode == contracts.Honeypot || c.DecoyPath != "" && r.URL.EscapedPath() == c.DecoyPath {
		return d.respond(d.route.Load(), c.Site, ip, d.baseMount(c), c.WebPage, w, r)
	}
	return false
}
func (d *managedDecoys) serve(plan, ip string, w http.ResponseWriter, req *http.Request) bool {
	v := d.route.Load()
	if v == nil || v.plan != plan || len(v.mounts) == 0 {
		return false
	}
	path := req.URL.EscapedPath()
	for _, m := range v.mounts {
		if m.Bundle != nil {
			if d.servePackage(v, m, ip, w, req) {
				return true
			}
			continue
		}
		if path == m.Path {
			site := v.site
			if site == "" {
				site = siteName(req.Host)
			}
			return d.respond(v, site, ip, m, "", w, req)
		}
	}
	return false
}
func (d *managedDecoys) respond(v *routeSet, site, ip string, m mount, page string, w http.ResponseWriter, req *http.Request) bool {
	ip = canonicalIP(ip)
	now := time.Now().UTC()
	mac := hmac.New(sha256.New, d.sessionKey)
	mac.Write([]byte(now.Format("2006-01-02") + "|" + site + "|" + ip))
	event := contracts.Event{ID: uuid.NewString(), Time: now, Kind: "honeypot",
		Result:  contracts.DetectionResult{Action: "isolated", Evidence: contracts.Evidence{Coverage: "decoy"}},
		Session: &contracts.HoneypotSession{ID: hex.EncodeToString(mac.Sum(nil)[:12])}}
	c := captureVisit(w, req, site, ip, m)
	c.ID, c.Time, c.Session = event.ID, now.UnixMilli(), event.Session.ID
	result := trapResult{Code: 503, MIME: "text/plain; charset=utf-8", Reply: "Service Unavailable"}
	c.Disposition = "error"
	if t, ok := d.template(m.Kind); ok {
		c.Name, c.Revision = t.Name, t.Revision
		// The router has its own deadline. A peer closing after submission
		// must not cancel evaluation of an already captured signal.
		if r, err := t.run(context.WithoutCancel(req.Context()), c.Method, c.Signals, c.Body != ""); err == nil {
			applyWebPage(page, &c, &r)
			result = r
			c.Reports = r.Reports
			c.Disposition = ""
			d.decide(v, m, &c, r)
			if c.Disposition == "banned" || c.Disposition == "covered" {
				result = trapResult{Code: 403, MIME: "text/plain; charset=utf-8", Reply: "Forbidden"}
			}
		}
	}
	if c.Method == "HEAD" {
		result.Reply = ""
	}
	c.Code, c.Reply = result.Code, &result.Reply
	d.queue(isolatedVisit{event, &c})
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	if page != "" && result.MIME == "text/html; charset=utf-8" {
		isolatedHeaders(h)
	}
	h.Set("Content-Type", result.MIME)
	if c.Code == 405 && !customTrapID.MatchString(c.Kind) {
		h.Set("Allow", "GET, HEAD")
	}
	w.WriteHeader(c.Code)
	if result.Reply != "" {
		_, _ = w.Write([]byte(result.Reply))
	}
	return true
}
func (d *managedDecoys) queue(e isolatedVisit) bool {
	d.gate.RLock()
	defer d.gate.RUnlock()
	if !d.closed {
		if d.xdr != nil && e.capture != nil {
			d.xdr.capture(e.capture)
		}
		select {
		case d.events <- e:
			return true
		default:
		}
	}
	d.dropped.Add(1)
	return false
}
func (d *managedDecoys) stop() {
	d.gate.Lock()
	d.closed = true
	close(d.events)
	d.gate.Unlock()
	d.releaseRemoved(nil, d.route.Load())
	if all := d.scripts.Load(); all != nil {
		closeTraps(*all)
	}
}
func (d *managedDecoys) writer() {
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	batch := make([]isolatedVisit, 0, 100)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if d.write(batch) != nil {
			d.dropped.Add(uint64(len(batch)))
		} else {
			d.stored.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case e, ok := <-d.events:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-timer.C:
			flush()
		}
	}
}
func (d *managedDecoys) write(batch []isolatedVisit) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insert, err := tx.Prepare("INSERT INTO decoy_events(created,data) VALUES(?,?)")
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, visit := range batch {
		e := visit.event
		if c := visit.capture; c != nil {
			data, err := json.Marshal(c)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO trap_captures(site,created,ip,session,mount_path,path,kind,important,data) VALUES(?,?,?,?,?,?,?,?,?)", c.Site, e.Time.Unix(), c.IP, c.Session, c.MountPath, c.Path, c.Kind, c.Important, data); err != nil {
				return err
			}
		}
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err = insert.Exec(e.Time.Unix(), b); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM trap_captures WHERE seq<=(SELECT MAX(seq) FROM trap_captures)-10000"); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM decoy_events WHERE seq<=(SELECT MAX(seq) FROM decoy_events)-60 OR created<?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *server) recent() ([]contracts.Event, error) {
	events, err := s.App.Recent()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT data FROM decoy_events WHERE created>=? ORDER BY seq DESC LIMIT 60", time.Now().Add(-7*24*time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		var e contracts.Event
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &e); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	slices.SortStableFunc(events, func(a, b contracts.Event) int { return b.Time.Compare(a.Time) })
	return events[:min(60, len(events))], rows.Err()
}
