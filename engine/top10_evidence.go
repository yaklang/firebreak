package engine

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

const (
	top10NumShards       = 32
	top10MaxIPsPerShard  = 16 // 32 * 16 = 512 active suspicious IPs tracked concurrently
	top10MaxPerIP        = 10
	top10MaxTotalBytes   = 16 << 20 // 16 MiB hard cap across all cached Top-10 forensic items
	top10DefaultEntryTTL = 10 * time.Minute
)

type scoredEvidence struct {
	score float32
	bytes int
	match p.Match
}

type ipEvidenceBucket struct {
	ip        string
	updatedAt time.Time
	items     []scoredEvidence // sorted ascending by score (items[0] is min-score for O(1) check)
	totalByte int
}

type top10Shard struct {
	mu      sync.Mutex
	buckets map[string]*ipEvidenceBucket
}

// top10EvidenceStore maintains a fixed-bound, 32-shard per-IP Top-10 max-score
// forensic evidence cache on Edge. When an IP crosses the SecVec / EdgeGuard trigger,
// its 10 highest-scoring attack requests are promoted to the idle-bandwidth Outbox lane.
type top10EvidenceStore struct {
	shards     [top10NumShards]top10Shard
	totalBytes atomic.Int64
}

func newTop10EvidenceStore() *top10EvidenceStore {
	s := &top10EvidenceStore{}
	for i := range s.shards {
		s.shards[i].buckets = make(map[string]*ipEvidenceBucket, top10MaxIPsPerShard)
	}
	return s
}

func shardForIP(ip string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(ip); i++ {
		h ^= uint32(ip[i])
		h *= 16777619
	}
	return h & (top10NumShards - 1)
}

func estimateMatchBytes(m *p.Match) int {
	return 320 + len(m.Evidence) + len(m.Sample.Path) + len(m.Reason)
}

func (s *top10EvidenceStore) Push(ip string, score float32, event p.Match, now time.Time) {
	if s == nil || ip == "" {
		return
	}
	itemBytes := estimateMatchBytes(&event)
	if s.totalBytes.Load()+int64(itemBytes) > top10MaxTotalBytes {
		return
	}
	sh := &s.shards[shardForIP(ip)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	b, ok := sh.buckets[ip]
	if ok && now.Sub(b.updatedAt) > top10DefaultEntryTTL {
		s.totalBytes.Add(-int64(b.totalByte))
		delete(sh.buckets, ip)
		ok = false
	}
	if !ok {
		if len(sh.buckets) >= top10MaxIPsPerShard {
			// Evict oldest bucket in this shard
			var oldestIP string
			var oldestAt time.Time
			for k, v := range sh.buckets {
				if oldestIP == "" || v.updatedAt.Before(oldestAt) {
					oldestIP = k
					oldestAt = v.updatedAt
				}
			}
			if oldestIP != "" {
				s.totalBytes.Add(-int64(sh.buckets[oldestIP].totalByte))
				delete(sh.buckets, oldestIP)
			}
		}
		b = &ipEvidenceBucket{
			ip:    ip,
			items: make([]scoredEvidence, 0, top10MaxPerIP),
		}
		sh.buckets[ip] = b
	}

	b.updatedAt = now
	if len(b.items) >= top10MaxPerIP {
		// items[0] holds the minimum score among the current Top-10
		if score <= b.items[0].score {
			return
		}
		evicted := b.items[0].bytes
		b.totalByte -= evicted
		s.totalBytes.Add(-int64(evicted))
		b.items[0] = scoredEvidence{score: score, bytes: itemBytes, match: event}
	} else {
		b.items = append(b.items, scoredEvidence{score: score, bytes: itemBytes, match: event})
	}
	b.totalByte += itemBytes
	s.totalBytes.Add(int64(itemBytes))

	slices.SortFunc(b.items, func(a, c scoredEvidence) int {
		if a.score < c.score {
			return -1
		}
		if a.score > c.score {
			return 1
		}
		return 0
	})
}

// DrainTop10 extracts and clears up to the 10 highest-scoring forensic matches for ip,
// ordered from highest score to lowest, tagging each with incidentID for Core correlation.
func (s *top10EvidenceStore) DrainTop10(ip, incidentID string) []p.Match {
	if s == nil || ip == "" {
		return nil
	}
	sh := &s.shards[shardForIP(ip)]
	sh.mu.Lock()
	b, ok := sh.buckets[ip]
	if !ok || len(b.items) == 0 {
		sh.mu.Unlock()
		return nil
	}
	delete(sh.buckets, ip)
	s.totalBytes.Add(-int64(b.totalByte))
	sh.mu.Unlock()

	out := make([]p.Match, 0, len(b.items))
	for i := len(b.items) - 1; i >= 0; i-- {
		m := b.items[i].match
		if m.SecVec != nil {
			sv := *m.SecVec
			sv.IncidentID = incidentID
			sv.DigestOnly = false
			m.SecVec = &sv
		} else {
			m.SecVec = &p.SecVecVerdictMeta{IncidentID: incidentID}
		}
		out = append(out, m)
	}
	return out
}
