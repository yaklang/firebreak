package community

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/internal/geoip"
	"github.com/yaklang/firebreak/policy"
)

// Local-only analytics. Never attach these fields to contracts.Event, reviews,
// model prompts or the public CLI. Ordinary visits are stored as city counts.
type peer struct {
	site, ip string
	stamp    int64
}
type signal struct {
	sample         policy.Sample
	engine, reason string
	event          contracts.Event
}
type telemetry struct {
	packetBuffer
	xdr       *xdrExport
	intel     *xdrIntel
	db        *sql.DB
	visits    chan peer
	signals   chan signal
	dropped   atomic.Uint64
	resolver  atomic.Pointer[geoip.Resolver]
	geoFailed atomic.Bool
	// The worker owns the short-lived address cache.
	places    map[string]geoip.Source
	connected bool
}

func openTelemetry(root string) (*telemetry, error) {
	path := filepath.Join(root, "analysis.sqlite3")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite3", (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=2500")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	_, err = db.Exec(`
    CREATE TABLE IF NOT EXISTS visits (
        site TEXT, minute INTEGER, country TEXT, city TEXT, lat REAL, lon REAL, requests INTEGER,
        UNIQUE(site,minute,country,city,lat,lon));
    CREATE INDEX IF NOT EXISTS visits_by_minute ON visits(minute);
    CREATE TABLE IF NOT EXISTS detections (
        id TEXT NOT NULL UNIQUE, site TEXT NOT NULL, stamp INTEGER NOT NULL, ip TEXT NOT NULL, method TEXT, path TEXT, engine TEXT,
        category TEXT, rule TEXT, severity TEXT, action TEXT, semantic INTEGER, raw BLOB NOT NULL);
    CREATE INDEX IF NOT EXISTS detections_by_site ON detections(site, stamp DESC);
    CREATE INDEX IF NOT EXISTS detections_by_time ON detections(stamp);
    CREATE INDEX IF NOT EXISTS semantic_by_site ON detections(site,stamp) WHERE semantic=1;
    CREATE TABLE IF NOT EXISTS secvec_packets(id TEXT PRIMARY KEY, stamp INTEGER NOT NULL, data BLOB NOT NULL);
    `)
	if err != nil {
		db.Close()
		return nil, err
	}
	t := &telemetry{db: db, visits: make(chan peer, 8192), signals: make(chan signal, 512), places: make(map[string]geoip.Source)}
	if err = t.trim(); err != nil {
		db.Close()
		return nil, err
	}
	return t, nil
}

func (t *telemetry) trim() error {
	t.expirePackets()
	if _, err := t.db.Exec("DELETE FROM secvec_packets WHERE stamp<? OR id NOT IN (SELECT id FROM detections WHERE semantic=1)", packetCutoff()); err != nil {
		return err
	}
	oldest := time.Now().Add(-7 * 24 * time.Hour).Unix()
	if _, err := t.db.Exec("DELETE FROM visits WHERE minute<? OR rowid <= (SELECT max(rowid) FROM visits)-120000", oldest); err != nil {
		return err
	}
	_, err := t.db.Exec("DELETE FROM detections WHERE stamp<? OR rowid <= (SELECT max(rowid) FROM detections)-10000", oldest)
	return err
}

func (t *telemetry) access(site, ip string) {
	select {
	case t.visits <- peer{site, ip, time.Now().UnixMilli()}:
	default:
		t.dropped.Add(1)
	}
}
func (t *telemetry) detect(sample policy.Sample, engine, reason string, ev contracts.Event) {
	if t.xdr != nil {
		t.xdr.detect(sample, engine, ev)
	}
	select {
	case t.signals <- signal{sample, engine, reason, ev}:
	default:
		t.dropped.Add(1)
	}
}

func siteName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
func canonicalIP(raw string) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}
func (t *telemetry) locate(ip string) geoip.Source {
	src := geoip.Source{IP: ip, Country: "UNKNOWN"}
	if a, err := netip.ParseAddr(ip); err == nil {
		if a.IsPrivate() || !a.IsGlobalUnicast() || a.IsLoopback() {
			src.Country = "LOCAL"
		} else if r := t.resolver.Load(); r != nil {
			if v, ok := r.Lookup(ip); ok {
				return v
			}
		}
	}
	return src
}
func (t *telemetry) place(ip string) geoip.Source {
	if v, ok := t.places[ip]; ok {
		return v
	}
	if len(t.places) >= 4096 {
		clear(t.places)
	}
	v := t.locate(canonicalIP(ip))
	t.places[ip] = v
	return v
}

// Keep route context, dropping parameters, opaque segments and credentials.
func logPath(path string) string {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	parts := strings.SplitN(path, "/", 12)
	hide := false
	for i, part := range parts {
		key := strings.ToLower(part)
		if hide || len(part) > 32 || strings.ContainsAny(part, "@;=") || i == 11 {
			parts[i] = "…"
		}
		hide = key == "token" || key == "reset" || key == "activate" || key == "secret" || key == "password"
	}
	return strings.Join(parts, "/")
}
func category(hit signal) string {
	if v := hit.event.Result.Semantic; v != nil && v.ClassCN != "" {
		return v.ClassCN
	}
	if hit.reason != "" && len(hit.reason) <= 128 {
		return hit.reason
	}
	if rule := hit.event.Result.Evidence.Rule; rule != "" {
		return rule
	}
	return "其他命中"
}

type area struct {
	site          string
	minute        int64
	country, city string
	lat, lon      float64
}

func (t *telemetry) flush(visits map[area]int, hits []signal) error {
	if len(visits)+len(hits) == 0 {
		return nil
	}
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(visits) > 0 {
		insert, err := tx.Prepare(`INSERT INTO visits VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET requests=requests+excluded.requests`)
		if err != nil {
			return err
		}
		defer insert.Close()
		for a, n := range visits {
			if _, err = insert.Exec(a.site, a.minute, a.country, a.city, a.lat, a.lon, n); err != nil {
				return err
			}
		}
	}
	if len(hits) > 0 {
		insert, err := tx.Prepare(`INSERT OR IGNORE INTO detections VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer insert.Close()
		wrotePacket := false
		for _, h := range hits {
			v, e := h.event.Result, h.event
			raw, err := json.Marshal(e)
			if err != nil || len(raw) > 64<<10 {
				t.dropped.Add(1)
				continue
			}
			res, err := insert.Exec(e.ID, siteName(h.sample.Host), e.Time.Unix(), canonicalIP(h.sample.IP), h.sample.Method, logPath(h.sample.Path), h.engine, category(h), v.Evidence.Rule, v.Evidence.Severity, v.Action, v.Semantic != nil, raw)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 1 && v.Semantic != nil {
				if pkt := t.takePacket(e.ID); pkt != nil && e.Time.Unix() >= packetCutoff() {
					if _, err = tx.Exec("INSERT OR REPLACE INTO secvec_packets VALUES(?,?,?)", e.ID, e.Time.Unix(), pkt); err != nil {
						return err
					}
					wrotePacket = true
				}
			}
		}
		if wrotePacket {
			if _, err := tx.Exec("DELETE FROM secvec_packets WHERE rowid <= (SELECT rowid FROM secvec_packets ORDER BY rowid DESC LIMIT 1 OFFSET 512)"); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (t *telemetry) run(ctx context.Context) {
	defer t.db.Close()
	if r, err := geoip.Bundled(); err == nil {
		t.resolver.Store(r)
	} else {
		t.geoFailed.Store(true)
	}
	visits := make(map[area]int)
	hits := make([]signal, 0, 128)
	written := 0
	flush := func() {
		if t.flush(visits, hits) != nil {
			t.dropped.Add(uint64(len(hits)))
			for _, n := range visits {
				t.dropped.Add(uint64(n))
			}
		} else {
			written += len(hits) + len(visits)
		}
		clear(visits)
		clear(hits)
		hits = hits[:0]
		// Also enforce rotation during sustained bursts between timer ticks.
		if written >= 1024 {
			if err := t.trim(); err != nil {
				t.dropped.Add(1)
			}
			written = 0
		}
	}
	add := func(v peer) {
		g := t.place(v.ip)
		site := siteName(v.site)
		if t.intel != nil {
			t.intel.visit(site, g.IP, v.stamp, t.xdr)
		}
		visits[area{site, v.stamp / 60000 * 60, g.Country, g.City, g.Latitude, g.Longitude}]++
	}
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			for n := len(t.visits); n > 0; n-- {
				add(<-t.visits)
			}
			for n := len(t.signals); n > 0; n-- {
				hits = append(hits, <-t.signals)
			}
			flush()
			return
		case v := <-t.visits:
			add(v)
		case h := <-t.signals:
			hits = append(hits, h)
		case <-timer.C:
			flush()
		case <-prune.C:
			if err := t.trim(); err != nil {
				t.dropped.Add(1)
			}
			written = 0
			clear(t.places)
		}
		if len(hits) >= 128 || len(visits) >= 2048 {
			flush()
		}
	}
}

// Keep old pinned SDK builds usable during the staged two-repository upgrade.
// A missing tap is explicitly reported, never rendered as zero traffic.
type localTap interface {
	SetLocalObserver(func(string, string), func(policy.Sample, string, string, contracts.Event))
}

func (s *server) analysisSite(ctx context.Context) (string, error) {
	if site := s.App.Current().Site; site != "" {
		return siteName(site), nil
	}
	if p := s.plan(ctx); p != nil && p.State == "active" {
		return siteName(p.Domain), nil
	}
	return "", errors.New("请先接入网站")
}
