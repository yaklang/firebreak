package community

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

type semanticQuery struct {
	Period, Search, Category, Cursor, ID string
	WithPacket                           bool
}

type semanticRow struct {
	logEntry
	Tier        string          `json:"tier"`
	CWE         string          `json:"cwe,omitempty"`
	Credibility float32         `json:"credibility"`
	Confidence  float32         `json:"confidence,omitempty"`
	HTTP        string          `json:"http"`
	HasPacket   bool            `json:"hasPacket,omitempty"`
	Request     *requestPreview `json:"request,omitempty"`
}
type semanticPage struct {
	Rows  []semanticRow  `json:"rows"`
	Next  string         `json:"next,omitempty"`
	Stats *semanticStats `json:"stats,omitempty"`
}

type semanticStats struct {
	Total      int            `json:"total"`
	Sources    int            `json:"sources"`
	Blocked    int            `json:"blocked"`
	Packets    int            `json:"packets,omitempty"`
	Categories []distribution `json:"categories"`
}

type semanticDetail struct {
	Event  json.RawMessage `json:"event"`
	Packet json.RawMessage `json:"packet,omitempty"`
}

// Field evidence refers to byte offsets in the normalized request.
type httpSummary struct {
	Result struct {
		Alert, Review bool
		Evidence      struct {
			Start, End int
			Localized  bool
			Field      struct{ Location string }
		}
		Coverage struct {
			InputBytes int `json:"input_bytes"`
		}
	}
}

const semanticPageSize = 30

func (t *telemetry) semantic(ctx context.Context, site string, q semanticQuery, admin bool) (any, error) {
	if q.ID != "" {
		var d semanticDetail
		err := t.db.QueryRowContext(ctx, "SELECT raw FROM detections WHERE site=? AND id=? AND semantic=1 AND stamp>=?", site, q.ID, time.Now().Add(-7*24*time.Hour).Unix()).Scan(&d.Event)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("未找到本站语义记录，可能已轮转")
		}
		if err != nil {
			return nil, err
		}
		if admin {
			err = t.db.QueryRowContext(ctx, "SELECT data FROM secvec_packets WHERE id=? AND stamp>=?", q.ID, packetCutoff()).Scan(&d.Packet)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
		}
		return d, nil
	}
	bounds, ok := periods[q.Period]
	if !ok || len(q.Search) > 128 || len(q.Category) > 256 || len(q.Cursor) > 48 || q.WithPacket && !admin {
		return nil, errors.New("请检查研判时间和筛选条件")
	}
	end := time.Now().Unix()/60*60 + 60
	where := " FROM detections"
	var args []any
	available, packet := "0", "NULL"
	if admin {
		where += " LEFT JOIN (SELECT id AS packet_id,data AS packet_data FROM secvec_packets WHERE stamp>=?) ON packet_id=detections.id"
		args = append(args, packetCutoff())
		available = "packet_id IS NOT NULL"
		packet = "packet_data"
	}
	where += " WHERE site=? AND semantic=1 AND stamp>=? AND stamp<?"
	args = append(args, site, end-bounds[0]*bounds[1], end)
	if q.WithPacket {
		where += " AND " + available
	}
	if v := strings.TrimSpace(q.Search); v != "" {
		where += " AND (instr(lower(ip||' '||method||' '||path||' '||category||' '||rule||' '||id),lower(?))>0"
		args = append(args, v)
		if admin {
			// Search retained content in place. No second copy in the seven-day
			// index, and no packet matching oracle for monitoring accounts.
			where += " OR (packet_id IS NOT NULL AND instr(lower(json_extract(CAST(packet_data AS TEXT),'$.wire')),lower(?))>0)"
			args = append(args, v)
		}
		where += ")"
	}
	// Keep the other category choices visible while narrowing the table.
	groupWhere, groupArgs := where, args
	if q.Category != "" {
		where += " AND category=?"
		args = append(args, q.Category)
	}
	tx, err := t.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	page := semanticPage{Rows: make([]semanticRow, 0, semanticPageSize)}
	if q.Cursor == "" {
		// Keep the first page and the filtered totals on the same snapshot.
		st := &semanticStats{Categories: []distribution{}}
		if err = tx.QueryRowContext(ctx, "SELECT count(*),count(distinct nullif(ip,'')),count(case when action IN ('block','blocked') then 1 end),coalesce(sum("+available+"),0)"+where, args...).Scan(&st.Total, &st.Sources, &st.Blocked, &st.Packets); err != nil {
			return nil, err
		}
		groups, err := tx.QueryContext(ctx, "SELECT category,count(*)"+groupWhere+" GROUP BY category ORDER BY count(*) DESC, category", groupArgs...)
		if err != nil {
			return nil, err
		}
		defer groups.Close()
		for groups.Next() {
			var g distribution
			if err = groups.Scan(&g.Name, &g.Hits); err != nil {
				return nil, err
			}
			st.Categories = append(st.Categories, g)
		}
		if err = groups.Err(); err != nil {
			return nil, err
		}
		page.Stats = st
	} else {
		stamp, seq, ok := strings.Cut(q.Cursor, ".")
		at, e1 := strconv.ParseInt(stamp, 10, 64)
		row, e2 := strconv.ParseInt(seq, 10, 64)
		if !ok || e1 != nil || e2 != nil || at <= 0 || row <= 0 {
			return nil, errors.New("翻页位置无效，请刷新列表")
		}
		// Tie-break same-second detections without skipping rows during inserts.
		where += " AND (stamp,detections.rowid)<(?,?)"
		args = append(args, at, row)
	}
	rows, err := tx.QueryContext(ctx, "SELECT detections.rowid,id,stamp,ip,method,path,engine,category,rule,severity,action,raw,"+packet+where+" ORDER BY stamp DESC,detections.rowid DESC LIMIT ?", append(args, semanticPageSize+1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var last int64
	for rows.Next() {
		if len(page.Rows) == semanticPageSize {
			page.Next = strconv.FormatInt(page.Rows[len(page.Rows)-1].Stamp, 10) + "." + strconv.FormatInt(last, 10)
			break
		}
		var r semanticRow
		var raw, data []byte
		if err = rows.Scan(&last, &r.ID, &r.Stamp, &r.IP, &r.Method, &r.Path, &r.Engine, &r.Category, &r.Rule, &r.Severity, &r.Action, &raw, &data); err != nil {
			return nil, err
		}
		var ev contracts.Event
		if err = json.Unmarshal(raw, &ev); err != nil {
			return nil, err
		}
		r.Semantic = true
		r.HTTP = "summary"
		var obs httpSummary
		if v := ev.Result.Semantic; v != nil {
			r.Credibility, r.Confidence, r.Tier, r.CWE = v.Credibility, v.Confidence, v.Tier, v.CWE
			if len(v.HTTP) > 0 && json.Unmarshal(v.HTTP, &obs) == nil && obs.Result.Coverage.InputBytes > 0 {
				switch {
				case obs.Result.Alert:
					r.HTTP = "alert"
				case obs.Result.Review:
					r.HTTP = "review"
				default:
					r.HTTP = "clear"
				}
			}
		}
		r.HasPacket = len(data) != 0
		if r.HasPacket {
			r.Request = previewPacket(data, obs)
		}
		page.Rows = append(page.Rows, r)
	}
	return page, rows.Err()
}
