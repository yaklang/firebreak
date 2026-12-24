package community

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type trapCapture struct {
	Important   bool         `json:"important,omitempty"`
	Version     string       `json:"version,omitempty"`
	Channel     string       `json:"channel,omitempty"`
	Entry       *issuedEntry `json:"entry,omitempty"`
	CrossIP     bool         `json:"crossIP,omitempty"`
	Observed    []string     `json:"observed,omitempty"`
	Media       string       `json:"media,omitempty"`
	Size        int          `json:"size,omitempty"`
	MountPath   string       `json:"mountPath"`
	Site        string       `json:"-"`
	ID          string       `json:"id"`
	Time        int64        `json:"time"`
	Session     string       `json:"session"`
	IP          string       `json:"ip"`
	Kind        string       `json:"kind"`
	Path        string       `json:"path"`
	Method      string       `json:"method"`
	Code        int          `json:"code"`
	Body        string       `json:"body,omitempty"`
	Signals     []string     `json:"signals"`
	Name        string       `json:"name,omitempty"`
	Revision    int          `json:"revision,omitempty"`
	Reports     []trapReport `json:"reports,omitempty"`
	Reply       *string      `json:"reply,omitempty"`
	Disposition string       `json:"disposition,omitempty"`
	Expires     int64        `json:"expires,omitempty"`
	Matched     []string     `json:"matched,omitempty"`
	Decision    string       `json:"decision,omitempty"`
}

func newVisit(r *http.Request, site, ip string, m mount) trapCapture {
	c := trapCapture{MountPath: m.Path, Site: site, IP: ip, Kind: m.Kind, Path: m.Path, Method: r.Method, Signals: []string{}}
	if m.Path == "/*" {
		c.Path = logPath(r.URL.Path)
		if secretValue.MatchString(c.Path) {
			c.Path = "/…"
		}
	}
	switch c.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE":
	default:
		c.Method = "OTHER"
	}
	return c
}

// Only the original single-path VM and retired packages consume these
// booleans. ZIP reports never infer a finding from a form key.
func captureVisit(w http.ResponseWriter, r *http.Request, site, ip string, m mount) trapCapture {
	c := newVisit(r, site, ip, m)
	hint := func(key string) {
		switch strings.ToLower(key) {
		case "password", "passwd", "pwd", "secret", "client_secret":
			c.Signals = add(c.Signals, "口令字段")
		case "token", "access_token", "api_key", "apikey", "authorization":
			c.Signals = add(c.Signals, "令牌字段")
		case "username", "user", "email", "account", "login":
			c.Signals = add(c.Signals, "账号字段")
		}
	}
	params := func(v string) {
		for v != "" {
			var pair string
			pair, v, _ = strings.Cut(v, "&")
			k, raw, ok := strings.Cut(pair, "=")
			if ok && raw != "" && len(k) <= 72 {
				value, decodeErr := url.QueryUnescape(raw)
				if name, err := url.QueryUnescape(k); err == nil && decodeErr == nil && strings.TrimSpace(value) != "" {
					hint(name)
				}
			}
		}
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		c.Signals = append(c.Signals, "认证头")
	}
	const limit = 8192
	if len(r.URL.RawQuery) <= limit {
		params(r.URL.RawQuery)
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return c
	}
	c.Body = "有正文 · 未解析"
	typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if typ == "multipart/form-data" {
		c.Body = "分段表单 · 未读取"
		return c
	}
	if typ != "application/json" && typ != "application/x-www-form-urlencoded" || r.ContentLength > limit || r.Header.Get("Content-Encoding") != "" {
		return c
	}
	ctl := http.NewResponseController(w)
	if ctl.SetReadDeadline(time.Now().Add(500*time.Millisecond)) == nil {
		defer ctl.SetReadDeadline(time.Time{})
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	defer clear(b)
	if err != nil || len(b) > limit {
		return c
	}
	if len(b) == 0 {
		c.Body = ""
		return c
	}
	if typ == "application/x-www-form-urlencoded" {
		c.Body = "表单"
		params(string(b))
		return c
	}
	if !json.Valid(b) {
		return c
	}
	c.Body = "JSON"
	dec := json.NewDecoder(bytes.NewReader(b))
	if first, _ := dec.Token(); first == json.Delim('{') {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				break
			}
			var raw json.RawMessage
			if dec.Decode(&raw) != nil {
				break
			}
			// An empty placeholder or a schema object is not a submitted value.
			var value string
			if json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) != "" {
				hint(key.(string))
			}
			clear(raw)
		}
	}
	return c
}

type captureQuery struct {
	Site, Search, Kind, Session, Cursor, MountPath string
	Important                                      bool
}
type capturePage struct {
	Rows      []trapCapture `json:"rows"`
	Total     int           `json:"total"`
	Sources   int           `json:"sources"`
	Important int           `json:"important"`
	Last      int64         `json:"last"`
	Next      string        `json:"next,omitempty"`
}

func (s *server) captures(ctx context.Context, q captureQuery) (capturePage, error) {
	out := capturePage{Rows: []trapCapture{}}
	site, err := s.analysisSite(ctx)
	if err != nil {
		return out, err
	}
	_, known := s.decoys.template(q.Kind)
	if q.Site != site || len(q.Search) > 128 || len(q.MountPath) > 128 || len(q.Session) > 64 || q.Kind != "" && !known && !(strings.HasPrefix(q.Kind, packagePrefix) && len(q.Kind) <= 68) && !customTrapID.MatchString(q.Kind) && q.Kind != "custom" {
		return out, errors.New("请核对网站与捕获条件")
	}
	where := " FROM trap_captures WHERE site=? AND created>=?"
	args := []any{site, time.Now().Add(-7 * 24 * time.Hour).Unix()}
	if q.Session != "" {
		where += " AND session=?"
		args = append(args, q.Session)
	}
	if q.MountPath != "" {
		where += " AND mount_path=?"
		args = append(args, q.MountPath)
	}
	if q.Kind == "custom" {
		builtins := slices.Concat(builtinPackages, retiredPackages)
		where += " AND (kind LIKE 'yak-%' OR (kind LIKE 'pkg:%' AND kind NOT IN (" + strings.TrimSuffix(strings.Repeat("?,", len(builtins)), ",") + ")))"
		for _, n := range builtins {
			args = append(args, packagePrefix+n)
		}
	} else if q.Kind != "" {
		where += " AND kind=?"
		args = append(args, q.Kind)
	}
	if q.Important {
		where += " AND important=1"
	}
	if v := strings.TrimSpace(q.Search); v != "" {
		where += " AND (instr(lower(ip||' '||path),lower(?))>0 OR instr(lower(json_extract(CAST(data AS TEXT),'$.reports')),lower(?))>0)"
		args = append(args, v, v)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if q.Cursor != "" {
		seq, e := strconv.ParseInt(q.Cursor, 10, 64)
		if e != nil || seq <= 0 {
			return out, errors.New("请刷新捕获列表")
		}
		where += " AND seq<?"
		args = append(args, seq)
	} else if err = tx.QueryRowContext(ctx, "SELECT count(*),count(distinct ip),coalesce(sum(important),0),coalesce(max(created),0)"+where, args...).Scan(&out.Total, &out.Sources, &out.Important, &out.Last); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT seq,data"+where+" ORDER BY seq DESC LIMIT 31", args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var seq int64
	for rows.Next() {
		if len(out.Rows) == 30 {
			out.Next = strconv.FormatInt(seq, 10)
			break
		}
		var raw []byte
		var c trapCapture
		if err = rows.Scan(&seq, &raw); err != nil {
			return out, err
		}
		if err = json.Unmarshal(raw, &c); err != nil {
			return out, err
		}
		out.Rows = append(out.Rows, c)
	}
	return out, rows.Err()
}
