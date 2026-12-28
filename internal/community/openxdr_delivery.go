package community

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// A bogus Retry-After from a proxy must not silence the export for years.
func retryDelay(value string, fallback time.Duration) time.Duration {
	delay := fallback
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		delay = time.Duration(seconds) * time.Second
	} else if t, err := http.ParseTime(value); err == nil {
		delay = time.Until(t)
	}
	return min(max(time.Second, delay), 5*time.Minute)
}

func rejectedLines(r io.Reader, batch []xdrLine) []xdrLine {
	var reply struct {
		Error struct {
			Lines []struct{ Line int }
		}
	}
	if json.NewDecoder(io.LimitReader(r, 64<<10)).Decode(&reply) != nil {
		return nil
	}
	var bad []xdrLine
	seen := make(map[int]bool)
	for _, v := range reply.Error.Lines {
		if v.Line < 1 || v.Line > len(batch) {
			return nil
		}
		if !seen[v.Line] {
			seen[v.Line] = true
			bad = append(bad, batch[v.Line-1])
		}
	}
	return bad
}

// A nonzero delay reloads the oldest outstanding lines after backoff.
// A permanent rejection stops only the sender, leaving collection active.
func (x *xdrExport) send(ctx context.Context, batch []xdrLine, backoff time.Duration) (delay time.Duration, stop bool) {
	var body bytes.Buffer
	for _, line := range batch {
		body.Write(line.body)
		body.WriteByte('\n')
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.endpoint, &body)
	if err != nil {
		x.report("invalid endpoint, delivery stopped")
		return 0, true
	}
	req.Header.Set("Authorization", "Bearer "+x.token)
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := x.client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			x.report("request failed, retrying")
		}
		return backoff, false
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	switch {
	case status == 202:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		err = x.remove(batch, "")
	case status == 400:
		bad := rejectedLines(resp.Body, batch)
		if len(bad) == 0 {
			x.report("HTTP 400 without valid line numbers, delivery stopped")
			return 0, true
		}
		err = x.remove(bad, "HTTP 400")
	case status == 413:
		if len(batch) == 1 {
			err = x.remove(batch, "HTTP 413")
			break
		}
		resp.Body.Close()
		mid := len(batch) / 2
		if d, stop := x.send(ctx, batch[:mid], backoff); d != 0 || stop {
			return d, stop
		}
		return x.send(ctx, batch[mid:], backoff)
	case status == 408 || status == 429 || status >= 500:
		x.report(fmt.Sprintf("HTTP %d, retrying", status))
		return retryDelay(resp.Header.Get("Retry-After"), backoff), false
	default:
		x.report(fmt.Sprintf("HTTP %d, delivery stopped", status))
		return 0, true
	}
	if err != nil {
		x.report("outbox delete failed, retrying")
		return backoff, false
	}
	return 0, false
}

func (x *xdrExport) deliver(ctx context.Context) {
	defer x.client.CloseIdleConnections()
	backoff := time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		batch, err := x.ready(x.flushed.Load())
		if err != nil {
			x.report("outbox read failed, retrying")
			timer.Reset(backoff)
			backoff = min(time.Minute, backoff*2)
			continue
		}
		if len(batch) == 0 {
			timer.Reset(time.Second)
			continue
		}
		delay, stop := x.send(ctx, batch, backoff)
		if stop {
			return
		}
		if delay > 0 {
			backoff = min(time.Minute, backoff*2)
		} else {
			backoff = time.Second
		}
		timer.Reset(delay)
	}
}
