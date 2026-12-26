package community

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const xdrLimit = 50000

// A row starts as an open minute bucket. Persist the exact wire bytes
// before the first POST, removing the row from the merge index forever.
const xdrSchema = `
CREATE TABLE IF NOT EXISTS outbox(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, minute INTEGER, device TEXT, site TEXT, ip TEXT,
 engine TEXT, rule TEXT, label TEXT, action TEXT, uid TEXT, first INTEGER, last INTEGER,
 method TEXT, path TEXT, severity INTEGER, hits INTEGER DEFAULT 1, body BLOB);
CREATE UNIQUE INDEX IF NOT EXISTS active_bucket ON outbox(minute,device,ip,engine,rule,action) WHERE body IS NULL;
CREATE INDEX IF NOT EXISTS expiry ON outbox(first);`

func (x *xdrExport) store(batch []xdrHit, limit int) error {
	tx, err := x.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insert, err := tx.Prepare(`INSERT INTO outbox(minute,device,site,ip,engine,rule,label,action,uid,first,last,method,path,severity)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
 hits=hits+1, first=min(first,excluded.first), last=max(last,excluded.last),
 method=CASE WHEN excluded.severity>severity THEN excluded.method ELSE method END,
 path=CASE WHEN excluded.severity>severity THEN excluded.path ELSE path END,
 severity=max(severity,excluded.severity)`)
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, h := range batch {
		switch h.method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT":
		default:
			h.method = "OTHER"
		}
		if h.rule == "" || len(h.engine)+len(h.rule) > 255 || strings.IndexFunc(h.rule, unicode.IsControl) >= 0 {
			h.rule = "match"
		}
		_, err = insert.Exec(h.stamp/60000, x.device, xdrSite(h.site), canonicalIP(h.ip), h.engine, h.rule, h.label, h.action, h.uid, h.stamp, h.stamp, h.method, xdrPath(h.path), h.level())
		if err != nil {
			return err
		}
	}
	res, err := tx.Exec("DELETE FROM outbox WHERE seq <= (SELECT seq FROM outbox ORDER BY seq DESC LIMIT 1 OFFSET ?)", limit)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	x.dropped.Add(uint64(n))
	return nil
}

func (x *xdrExport) expire(now time.Time) {
	res, err := x.db.Exec("DELETE FROM outbox WHERE first < ?", now.Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		x.report("outbox expiry failed")
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		x.dropped.Add(uint64(n))
		x.report(fmt.Sprintf("dropped %d findings older than seven days", n))
	}
}

func (x *xdrExport) collect(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	batch := make([]xdrHit, 0, 256)
	flush := func() {
		for n := len(x.in); n > 0; n-- {
			batch = append(batch, <-x.in)
		}
		if len(batch) > 0 && x.store(batch, xdrLimit) != nil {
			x.dropped.Add(uint64(len(batch)))
			x.report("failed to persist hits")
		}
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case h := <-x.in:
			batch = append(batch, h)
			if len(batch) >= 256 {
				flush()
			}
		case now := <-tick.C:
			// Seal a minute only after its final write, even if the
			// sender wakes up before the first tick of the next minute.
			flush()
			x.flushed.Store(now.Unix() / 60)
		case now := <-prune.C:
			x.expire(now)
		}
	}
}

type xdrLine struct {
	seq  int64
	body []byte
}

func (x *xdrExport) ready(beforeMinute int64) ([]xdrLine, error) {
	tx, err := x.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT seq,body,device,site,ip,engine,rule,label,action,uid,first,last,method,path,severity,hits
 FROM outbox WHERE minute < ? AND first >= ? ORDER BY seq LIMIT 128`, beforeMinute, time.Now().Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []xdrLine
	var fresh []xdrLine
	size := 0
	for rows.Next() {
		var line xdrLine
		var h xdrHit
		var device string
		var end, count int64
		if err := rows.Scan(&line.seq, &line.body, &device, &h.site, &h.ip, &h.engine, &h.rule, &h.label, &h.action, &h.uid, &h.stamp, &end, &h.method, &h.path, &h.severity, &count); err != nil {
			return nil, err
		}
		if line.body == nil {
			line.body, err = h.finding(device, end, count)
			if err != nil {
				return nil, err
			}
			fresh = append(fresh, line)
		}
		size += len(line.body) + 1
		if size > 1<<20 {
			break
		}
		batch = append(batch, line)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, line := range fresh {
		if _, err = tx.Exec("UPDATE outbox SET body=? WHERE seq=?", line.body, line.seq); err != nil {
			return nil, err
		}
	}
	return batch, tx.Commit()
}

func (x *xdrExport) remove(lines []xdrLine, reason string) error {
	ids := make([]any, len(lines))
	for i, line := range lines {
		ids[i] = line.seq
	}
	res, err := x.db.Exec("DELETE FROM outbox WHERE seq IN (?"+strings.Repeat(",?", len(ids)-1)+")", ids...)
	if err != nil {
		return err
	}
	if reason != "" {
		n, _ := res.RowsAffected()
		x.dropped.Add(uint64(n))
		x.report(fmt.Sprintf("%s: dropped outbox rows %v", reason, ids))
	} else {
		x.mu.Lock()
		x.lastSuccess = time.Now().UTC()
		x.mu.Unlock()
	}
	return nil
}
