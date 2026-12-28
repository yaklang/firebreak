package community

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

type xdrHealth struct {
	success atomic.Int64
	fault   atomic.Pointer[string]
}

func (h *xdrHealth) record(message string) {
	if message == "" {
		h.success.Store(time.Now().UnixMilli())
		h.fault.Store(nil)
		return
	}
	if old := h.fault.Swap(&message); old == nil || *old != message {
		log.Printf("OpenXDR: %s", message)
	}
}

func (h *xdrHealth) status() map[string]any {
	return map[string]any{"lastSuccess": h.success.Load(), "lastError": h.fault.Load()}
}

type xdrRemote struct {
	base, token string
	client      *http.Client
}

func newRemote(name string) (xdrRemote, error) {
	base, err := xdrBase()
	if err != nil || base == "" {
		return xdrRemote{}, errors.New("missing or invalid FIREBREAK_OPENXDR_URL")
	}
	token, err := xdrToken(name)
	if err != nil {
		return xdrRemote{}, err
	}
	return xdrRemote{base: base, token: token, client: xdrClient()}, nil
}

// Do not expose remote errors, response bodies or URLs to logs or status.
func (x xdrRemote) request(ctx context.Context, path string, body []byte, etag string) (*http.Response, string) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, x.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, "request"
	}
	req.Header.Set("Authorization", "Bearer "+x.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := x.client.Do(req)
	if err != nil {
		return nil, "request"
	}
	if res.StatusCode != http.StatusOK && !(etag != "" && res.StatusCode == http.StatusNotModified) {
		res.Body.Close()
		return res, fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	return res, ""
}

func (s *server) claim(ctx context.Context) string {
	x := s.executor
	site, _ := s.policySite(ctx)
	res, fault := x.request(ctx, "/actions/claim", []byte(`{"wait":10}`), "")
	if fault != "" {
		return fault
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	var batch struct{ Actions []json.RawMessage }
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &batch) != nil || batch.Actions == nil || len(batch.Actions) > 10 {
		return "payload"
	}
	// Date is only a veto. It can never extend a signed deadline.
	date, err := http.ParseTime(res.Header.Get("Date"))
	skew := err == nil && time.Since(date).Abs() > xdrClockTolerance
	if skew {
		fault = "clock"
	}
	for _, item := range batch.Actions {
		var e xdrEnvelope
		if json.Unmarshal(item, &e) != nil {
			fault = "payload"
			continue
		}
		a, problem := x.verify(e)
		if problem != "" {
			fault = problem
			continue
		}
		if err = s.executeAction(ctx, site, a, skew); err != nil {
			fault = "storage"
			continue
		}
		select {
		case x.wake <- struct{}{}:
		default:
		}
	}
	return fault
}

func (s *server) pollActions(ctx context.Context) {
	x := s.executor
	defer x.client.CloseIdleConnections()
	timer := time.NewTimer(0)
	defer timer.Stop()
	delay := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		start := time.Now()
		fault := s.claim(ctx)
		if ctx.Err() != nil {
			return
		}
		x.claims.record(fault)
		if fault != "" {
			timer.Reset(delay)
			delay = min(time.Minute, delay*2)
		} else {
			delay = time.Second
			timer.Reset(max(0, time.Second-time.Since(start)))
		}
	}
}

func permanentReceiptError(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return code >= 400 && code < 500
}

// Read a bounded batch and release the single SQLite connection before POST.
// A permanent rejection must not starve later receipts.
func (s *server) postReceipts(ctx context.Context) (string, bool) {
	x := s.executor
	rows, err := s.db.QueryContext(ctx, "SELECT id,receipt FROM xdr_actions WHERE executor=? AND pending=1 ORDER BY rowid LIMIT 32", x.id)
	if err != nil {
		return "storage", false
	}
	type pending struct {
		id   string
		body []byte
	}
	var batch []pending
	for rows.Next() {
		var p pending
		if rows.Scan(&p.id, &p.body) != nil {
			rows.Close()
			return "storage", false
		}
		batch = append(batch, p)
	}
	rows.Close()
	if rows.Err() != nil {
		return "storage", false
	}
	for _, p := range batch {
		res, fault := x.request(ctx, "/actions/"+p.id+"/receipt", p.body, "")
		state := 0
		if fault == "" {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
		} else if res != nil && permanentReceiptError(res.StatusCode) {
			state = -1
		} else {
			return fault, false
		}
		if _, err = s.db.ExecContext(ctx, "UPDATE xdr_actions SET pending=? WHERE executor=? AND id=?", state, x.id, p.id); err != nil {
			return "storage", false
		}
		x.receipts.record(fault)
	}
	return "", len(batch) == 32
}

func (s *server) retryReceipts(ctx context.Context) {
	x := s.executor
	delay := time.Second
	for ctx.Err() == nil {
		fault, more := s.postReceipts(ctx)
		if ctx.Err() != nil {
			return
		}
		if fault != "" {
			x.receipts.record(fault)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(time.Minute, delay*2)
			continue
		}
		delay = time.Second
		if !more {
			select {
			case <-ctx.Done():
				return
			case <-x.wake:
			}
		}
	}
}

func (s *server) actionStatus() map[string]any {
	x := s.executor
	var pending, rejected int
	err := s.db.QueryRow(`SELECT count(*) FILTER(WHERE pending=1), count(*) FILTER(WHERE pending=-1)
 FROM xdr_actions WHERE executor=? AND pending<>0`, x.id).Scan(&pending, &rejected)
	if err != nil {
		pending, rejected = -1, -1
	}
	return map[string]any{"direct": x.direct, "claims": x.claims.status(), "receipts": x.receipts.status(), "pending": pending, "rejected": rejected, "signatureErrors": x.signatureErrors.Load()}
}
