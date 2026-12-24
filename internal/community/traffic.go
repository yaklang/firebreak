package community

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"time"
)

// One bounded series per active site. Sample existing counters off the request
// path. A new binding, a counter reset or a sleep gap starts a fresh window.
type interval struct {
	End      int64  `json:"end"`
	Requests uint64 `json:"requests"`
	Blocked  uint64 `json:"blocked"`
}
type trafficWindow struct {
	mu     sync.Mutex
	key    string
	last   interval
	points []interval
}

func (w *trafficWindow) add(key string, now interval) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.last
	if key == "" || w.key != key || now.End-p.End > 20 || now.End <= p.End || now.Requests < p.Requests || now.Blocked < p.Blocked {
		w.points = nil
	} else {
		if len(w.points) == 60 {
			copy(w.points, w.points[1:])
			w.points = w.points[:59]
		}
		w.points = append(w.points, interval{now.End, now.Requests - p.Requests, now.Blocked - p.Blocked})
	}
	w.last = now
	w.key = key
}

func (w *trafficWindow) read(key string) []interval {
	w.mu.Lock()
	defer w.mu.Unlock()
	if key != w.key {
		return nil
	}
	return slices.Clone(w.points)
}

func (s *server) sampleTraffic(ctx context.Context) {
	timer := time.NewTicker(15 * time.Second)
	defer timer.Stop()
	for {
		st := s.App.Status()
		key := ""
		data := interval{End: time.Now().Unix()}
		if st.Policy.Site != "" {
			key = strconv.FormatInt(st.Policy.Revision, 10)
			data.Requests, data.Blocked = st.Stats.Requests, st.Stats.Blocked
		} else {
			for _, row := range s.sites.Traffic() {
				if row.PlanState == "active" && row.Observation != "nginx-log" {
					key = row.ID
					data.Requests, data.Blocked = row.Requests, row.Blocked
					break
				}
			}
		}
		s.traffic.add(key, data)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
