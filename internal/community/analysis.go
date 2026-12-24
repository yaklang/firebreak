package community

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/firebreak/internal/geoip"
)

type analysisRequest struct {
	View, Period, IP, Category, Search, ID string
	Page                                   int
	SemanticOnly                           bool
	Scroll                                 bool
	Cursor                                 string
}
type logEntry struct {
	ID       string `json:"id"`
	Stamp    int64  `json:"stamp"`
	IP       string `json:"ip"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Engine   string `json:"engine"`
	Category string `json:"category"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
	Semantic bool   `json:"semantic"`
}
type trendPoint struct {
	Start    int64 `json:"start"`
	Requests int   `json:"requests"`
	Hits     int   `json:"hits"`
	Blocked  int   `json:"blocked"`
}
type regionCount struct {
	Country  string  `json:"country"`
	City     string  `json:"city"`
	Lat      float64 `json:"lat"`
	Lon      float64 `json:"lon"`
	Requests int     `json:"requests"`
	Hits     int     `json:"hits"`
}
type distribution struct {
	Name string `json:"name"`
	Hits int    `json:"hits"`
}
type related struct {
	Start  int64    `json:"start"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Rule   string   `json:"rule"`
	Peers  []string `json:"peers"`
	Total  int      `json:"total"`
}
type sourceRow struct {
	geoip.Source
	First      int64          `json:"first"`
	Last       int64          `json:"last"`
	Hits       int            `json:"hits"`
	Blocked    int            `json:"blocked"`
	Semantic   int            `json:"semantic"`
	Categories []distribution `json:"categories"`
	Related    *related       `json:"related,omitempty"`
	methods    map[string]int
}
type episode struct {
	First int64 `json:"first"`
	Last  int64 `json:"last"`
	Hits  int   `json:"hits"`
}
type analysisResult struct {
	Episodes    []episode      `json:"episodes,omitempty"`
	Site        string         `json:"site"`
	Geo         string         `json:"geo"`
	Connected   bool           `json:"connected"`
	Dropped     uint64         `json:"dropped"`
	Requests    int            `json:"requests"`
	Hits        int            `json:"hits"`
	Blocked     int            `json:"blocked"`
	Semantic    int            `json:"semantic"`
	SourceCount int            `json:"sourceCount"`
	Categories  []distribution `json:"categories"`
	Trend       []trendPoint   `json:"trend"`
	Places      []regionCount  `json:"places,omitempty"`
	Sources     []*sourceRow   `json:"sources,omitempty"`
	Source      *sourceRow     `json:"source,omitempty"`
	Logs        []logEntry     `json:"logs,omitempty"`
	Total       int            `json:"total"`
	Page        int            `json:"page"`
	Limited     bool           `json:"limited"`
	Next        string         `json:"next,omitempty"`
}

func ranked(counts map[string]int) []distribution {
	out := make([]distribution, 0, len(counts))
	for k, n := range counts {
		out = append(out, distribution{k, n})
	}
	slices.SortFunc(out, func(a, b distribution) int {
		if a.Hits != b.Hits {
			return b.Hits - a.Hits
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

const analysisPage = 12

// A continuation pins the time window and the last ingested detection.
// New hits can change an IP's rank as well as the newest log row.
type analysisWindow struct {
	end, last int64
	offset    int
}

func (w *analysisWindow) resume(cursor string) error {
	invalid := errors.New("翻页位置已失效，请刷新列表")
	if len(cursor) > 64 {
		return invalid
	}
	p := strings.Split(cursor, ".")
	if len(p) != 3 {
		return invalid
	}
	end, e1 := strconv.ParseInt(p[0], 10, 64)
	last, e2 := strconv.ParseInt(p[1], 10, 64)
	offset, e3 := strconv.Atoi(p[2])
	if e1 != nil || e2 != nil || e3 != nil || end > w.end || end < w.end-7*24*3600 || last <= 0 || offset < 1 || offset >= 10000 {
		return invalid
	}
	w.end, w.last, w.offset = end, last, offset
	return nil
}

func pageSlice[T any](rows []T, r *analysisResult, w analysisWindow) []T {
	r.Total = len(rows)
	if w.last > 0 {
		off := min(w.offset, r.Total)
		end := min(off+30, r.Total)
		if end < r.Total {
			r.Next = strconv.FormatInt(w.end, 10) + "." + strconv.FormatInt(w.last, 10) + "." + strconv.Itoa(end)
		}
		return rows[off:end]
	}
	r.Page = max(1, min(r.Page, (r.Total+analysisPage-1)/analysisPage))
	off := (r.Page - 1) * analysisPage
	return rows[off:min(len(rows), off+analysisPage)]
}

var periods = map[string][2]int64{"15m": {15, 60}, "1h": {60, 60}, "24h": {48, 1800}, "7d": {56, 10800}}

func (t *telemetry) query(ctx context.Context, site string, q analysisRequest) (any, error) {
	if q.View == "event" {
		var raw json.RawMessage
		err := t.db.QueryRowContext(ctx, "SELECT raw FROM detections WHERE site=? AND id=? AND stamp>=?", site, q.ID, time.Now().Add(-7*24*time.Hour).Unix()).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("日志已轮转或不属于当前站点")
		}
		return raw, err
	}
	bounds, ok := periods[q.Period]
	if !ok || q.View != "overview" && q.View != "sources" && q.View != "logs" || len(q.Search) > 128 || len(q.Category) > 256 || q.IP != "" && canonicalIP(q.IP) == "" {
		return nil, errors.New("请检查分析范围和筛选条件")
	}
	count, step := bounds[0], bounds[1]
	window := analysisWindow{end: time.Now().Unix()/60*60 + 60}
	if q.Scroll && q.Cursor != "" {
		if err := window.resume(q.Cursor); err != nil {
			return nil, err
		}
	}
	end := window.end
	start := end - count*step
	r := &analysisResult{Site: site, Geo: "ready", Connected: t.connected, Dropped: t.dropped.Load(), Page: q.Page, Trend: make([]trendPoint, count)}
	if t.geoFailed.Load() {
		r.Geo = "unavailable"
	} else if t.resolver.Load() == nil {
		r.Geo = "loading"
	}
	for i := range r.Trend {
		r.Trend[i].Start = start + int64(i)*step
	}
	// Use one SQLite snapshot, including the partially filled current minute.
	tx, err := t.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	places := map[regionCount]*regionCount{}
	place := func(key regionCount) *regionCount {
		if places[key] == nil {
			v := key
			places[key] = &v
		}
		return places[key]
	}
	if q.View == "overview" {
		rows, err := tx.QueryContext(ctx, `SELECT (minute-?)/?,sum(requests) FROM visits WHERE site=? AND minute>=? AND minute<? GROUP BY 1`, start, step, site, start, end)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var i, n int
			if err = rows.Scan(&i, &n); err != nil {
				return nil, err
			}
			r.Trend[i].Requests += n
			r.Requests += n
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
		rows, err = tx.QueryContext(ctx, `SELECT country,city,lat,lon,sum(requests) FROM visits WHERE site=? AND minute>=? AND minute<? GROUP BY 1,2,3,4`, site, start, end)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var p regionCount
			var n int
			if err = rows.Scan(&p.Country, &p.City, &p.Lat, &p.Lon, &n); err != nil {
				return nil, err
			}
			place(p).Requests += n
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	statement := `SELECT id,stamp,ip,method,path,engine,category,rule,severity,action,semantic FROM detections WHERE site=? AND stamp>=? AND stamp<?`
	args := []any{site, start, end}
	if q.Scroll && q.View != "overview" {
		if window.last == 0 {
			if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(rowid),0) FROM detections").Scan(&window.last); err != nil {
				return nil, err
			}
		}
		statement += " AND rowid<=?"
		args = append(args, window.last)
	}
	rows, err := tx.QueryContext(ctx, statement+" ORDER BY stamp DESC,rowid DESC LIMIT 10000", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sources := map[string]*sourceRow{}
	methods := map[string]int{}
	groups := make(map[pattern]map[string]int)
	search := strings.ToLower(strings.TrimSpace(q.Search))
	ip := canonicalIP(q.IP)
	focus := ""
	if q.View == "sources" {
		// A linked IP must stay selectable even when it ranks past the first page.
		focus, ip = ip, ""
	}
	needPeers := q.View == "sources" || ip != ""
	for seen := 1; rows.Next(); seen++ {
		if seen == 10000 {
			r.Limited = true
		}
		var h logEntry
		if err = rows.Scan(&h.ID, &h.Stamp, &h.IP, &h.Method, &h.Path, &h.Engine, &h.Category, &h.Rule, &h.Severity, &h.Action, &h.Semantic); err != nil {
			return nil, err
		}
		if (q.Category != "" && h.Category != q.Category) || (q.SemanticOnly && !h.Semantic) {
			continue
		}
		blocked := h.Action == "block" || h.Action == "blocked"
		if h.IP != "" {
			src := sources[h.IP]
			if src == nil {
				src = &sourceRow{Last: h.Stamp, methods: map[string]int{}}
				src.IP = h.IP
				if q.View == "overview" {
					src.Source = t.locate(h.IP)
				}
				sources[h.IP] = src
			}
			src.First = h.Stamp
			src.Hits++
			src.methods[h.Category]++
			if h.Semantic {
				src.Semantic++
			}
			if blocked {
				src.Blocked++
			}
			if q.View == "overview" {
				place(regionCount{Country: src.Country, City: src.City, Lat: src.Latitude, Lon: src.Longitude}).Hits++
			} else if needPeers && h.Rule != "" && h.Method != "" && h.Path != "" && !strings.Contains(h.Path, "…") {
				key := pattern{h.Stamp / 300 * 300, h.Method, h.Path, h.Rule}
				if groups[key] == nil {
					groups[key] = make(map[string]int)
				}
				groups[key][h.IP]++
			}
		}
		if ip != "" && ip != h.IP {
			continue
		}
		if q.View == "logs" && search != "" && !strings.Contains(strings.ToLower(strings.Join([]string{h.IP, h.Method, h.Path, h.Category, h.Rule, h.Engine}, " ")), search) {
			continue
		}
		if q.View == "logs" {
			r.Logs = append(r.Logs, h)
			if ip != "" {
				n := len(r.Episodes)
				if n == 0 || r.Episodes[n-1].First-h.Stamp > 1800 {
					r.Episodes = append(r.Episodes, episode{h.Stamp, h.Stamp, 1})
				} else {
					r.Episodes[n-1].First = h.Stamp
					r.Episodes[n-1].Hits++
				}
			}
		}
		r.Hits++
		methods[h.Category]++
		pt := &r.Trend[(h.Stamp-start)/step]
		pt.Hits++
		if blocked {
			pt.Blocked++
			r.Blocked++
		}
		if h.Semantic {
			r.Semantic++
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	r.Categories = ranked(methods)
	r.SourceCount = len(sources)
	if q.View == "overview" {
		for _, p := range places {
			r.Places = append(r.Places, *p)
		}
		slices.SortFunc(r.Places, func(a, b regionCount) int {
			return cmp.Or(b.Requests-a.Requests, b.Hits-a.Hits, strings.Compare(a.Country, b.Country), strings.Compare(a.City, b.City), cmp.Compare(a.Lat, b.Lat), cmp.Compare(a.Lon, b.Lon))
		})
		r.Places = mapPlaces(r.Places)
		return r, nil
	}
	associate(sources, groups)
	for _, s := range sources {
		s.Categories = ranked(s.methods)
		if q.View == "sources" && (search == "" || strings.Contains(strings.ToLower(s.IP), search)) {
			r.Sources = append(r.Sources, s)
		}
	}
	if q.View == "sources" {
		slices.SortFunc(r.Sources, func(a, b *sourceRow) int {
			if a.IP != b.IP && focus != "" {
				if a.IP == focus {
					return -1
				}
				if b.IP == focus {
					return 1
				}
			}
			return cmp.Or(b.Hits-a.Hits, cmp.Compare(b.Last, a.Last), strings.Compare(a.IP, b.IP))
		})
		r.Sources = pageSlice(r.Sources, r, window)
		for _, s := range r.Sources {
			s.Source = t.locate(s.IP)
		}
	} else {
		r.Source = sources[ip]
		if r.Source != nil {
			r.Source.Source = t.locate(ip)
		}
		r.Logs = pageSlice(r.Logs, r, window)
	}
	return r, nil
}

// The map draws at most 48 pins even when focused on a single country.
// Fold the long tail into an unpinned total so regional counters stay exact.
func mapPlaces(places []regionCount) []regionCount {
	out := places[:0]
	count := map[string]int{}
	rest := map[string]int{}
	for _, p := range places {
		c := p.Country
		if count[c] < 48 {
			out = append(out, p)
			count[c]++
			continue
		}
		i, ok := rest[c]
		if !ok {
			i = len(out)
			rest[c] = i
			out = append(out, regionCount{Country: c})
		}
		out[i].Requests += p.Requests
		out[i].Hits += p.Hits
	}
	return out
}

// Association is a lead, not attribution. Require repeated matches by each IP
// against the same route, method and rule in the same five-minute interval.
type pattern struct {
	start              int64
	method, path, rule string
}

func associate(sources map[string]*sourceRow, groups map[pattern]map[string]int) {
	for k, counts := range groups {
		if len(counts) < 2 {
			continue
		}
		var peers []string
		for ip, n := range counts {
			if n >= 2 {
				peers = append(peers, ip)
			}
		}
		if len(peers) < 2 {
			continue
		}
		slices.Sort(peers)
		for _, ip := range peers {
			s := sources[ip]
			if old := s.Related; old != nil && (old.Start > k.start || old.Start == k.start && (old.Total > len(peers)-1 || old.Total == len(peers)-1 && old.Rule+old.Method+old.Path <= k.rule+k.method+k.path)) {
				continue
			}
			lead := &related{Start: k.start, Method: k.method, Path: k.path, Rule: k.rule, Total: len(peers) - 1}
			for _, v := range peers {
				if v != ip {
					lead.Peers = append(lead.Peers, v)
				}
				if len(lead.Peers) == 5 {
					break
				}
			}
			s.Related = lead
		}
	}
}
