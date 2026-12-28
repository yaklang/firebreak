package community

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

type xdrIntel struct {
	xdrRemote
	cache  string
	scope  [sha256.Size]byte
	health xdrHealth
	view   atomic.Pointer[intelView]
	mu     sync.Mutex
	recent []intelVisit
}

type intelView struct {
	etag string
	ips  map[netip.Prefix][]indicator
	bits []int
}

type indicator struct {
	Source   string `json:"source"`
	Severity *int   `json:"severity"`
	CIDR     string `json:"cidr,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
}

type intelVisit struct {
	indicator
	IP    string `json:"ip"`
	Stamp int64  `json:"stamp"`
	site  string
}

func intelEnabled() bool {
	return os.Getenv("FIREBREAK_OPENXDR_INTEL_TOKEN") != "" || os.Getenv("FIREBREAK_OPENXDR_INTEL_TOKEN_FILE") != ""
}

func (s *server) openIntel() error {
	if !intelEnabled() {
		return nil
	}
	x, err := newRemote("FIREBREAK_OPENXDR_INTEL_TOKEN")
	if err != nil {
		return err
	}
	s.insights.intel = &xdrIntel{xdrRemote: x, cache: filepath.Join(s.Directory, "openxdr-intel.cache"),
		scope: sha256.Sum256([]byte(x.base + "\x00" + x.token))}
	return nil
}

func decodeIntel(body []byte, etag string) *intelView {
	var data struct {
		Indicators []struct {
			Type, Value, Source, Expires string
			Severity                     *int
		}
	}
	if json.Unmarshal(body, &data) != nil || data.Indicators == nil || len(data.Indicators) > 100000 {
		return nil
	}
	v := &intelView{etag: etag, ips: make(map[netip.Prefix][]indicator)}
	used := [129]bool{}
	now := time.Now()
	for _, row := range data.Indicators {
		var prefix netip.Prefix
		i := indicator{Source: row.Source, Severity: row.Severity}
		switch row.Type {
		case "ip":
			ip, err := netip.ParseAddr(row.Value)
			if err != nil || ip.Zone() != "" {
				return nil
			}
			ip = ip.Unmap()
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		case "cidr":
			p, err := netip.ParsePrefix(row.Value)
			if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p.Masked() != p {
				return nil
			}
			prefix = p
			i.CIDR = row.Value
		default:
			continue
		}
		if i.Severity != nil && (*i.Severity < 0 || *i.Severity > 6) {
			return nil
		}
		switch row.Source {
		case "openxdr:manual", "openxdr:confirmed":
			if i.Severity == nil {
				return nil
			}
		case "openxdr:blocked":
			i.Severity = nil
		default:
			return nil
		}
		if row.Expires != "" {
			end, err := time.Parse(time.RFC3339, row.Expires)
			if err != nil {
				return nil
			}
			if !end.After(now) {
				continue
			}
			i.Expires = end.Unix()
		}
		v.ips[prefix] = append(v.ips[prefix], i)
		used[prefix.Bits()] = true
	}
	for bits := 128; bits > 0; bits-- {
		if used[bits] {
			v.bits = append(v.bits, bits)
		}
	}
	return v
}

const intelBodyLimit = 32 << 20

// Keep large snapshots off the single connection used by local policy writes.
// A single header line binds the raw JSON and its ETag to this endpoint and token.
type intelHeader struct {
	Scope [sha256.Size]byte
	ETag  string
}

func (x *xdrIntel) readCache() *intelView {
	file, err := os.Open(x.cache)
	if err != nil {
		return nil
	}
	defer file.Close()
	const limit = intelBodyLimit + 4096
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return nil
	}
	line, body, ok := bytes.Cut(data, []byte{'\n'})
	var h intelHeader
	if !ok || len(body) > intelBodyLimit || json.Unmarshal(line, &h) != nil || h.Scope != x.scope {
		return nil
	}
	return decodeIntel(body, h.ETag)
}

func (x *xdrIntel) writeCache(body []byte, etag string) error {
	file, err := os.CreateTemp(filepath.Dir(x.cache), ".openxdr-intel-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = json.NewEncoder(file).Encode(intelHeader{Scope: x.scope, ETag: etag}); err == nil {
		_, err = file.Write(body)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), x.cache)
}

func (x *xdrIntel) refresh(ctx context.Context) string {
	etag := ""
	if v := x.view.Load(); v != nil {
		etag = v.etag
	}
	res, fault := x.request(ctx, "/intel?format=json&kinds=ip", nil, etag)
	if fault != "" {
		return fault
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, intelBodyLimit+1))
	if err != nil || len(body) > intelBodyLimit {
		return "payload"
	}
	v := decodeIntel(body, res.Header.Get("ETag"))
	if v == nil {
		return "payload"
	}
	x.view.Store(v) // A full disk must not freeze the feed.
	if err = x.writeCache(body, v.etag); err != nil {
		return "storage"
	}
	return ""
}

func (s *server) pollIntel(ctx context.Context) {
	x := s.insights.intel
	defer x.client.CloseIdleConnections()
	x.view.Store(x.readCache())
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			fault := x.refresh(ctx)
			if ctx.Err() != nil {
				return
			}
			x.health.record(fault)
			timer.Reset(time.Minute)
		}
	}
}

// Run on the existing telemetry worker. A blocked-only match is local context.
// Prefer an independent live indicator if several sources list the same IP.
func (x *xdrIntel) visit(site, ip string, stamp int64, export *xdrExport) {
	v := x.view.Load()
	if v == nil {
		return
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	var best indicator
	for _, bits := range v.bits {
		if bits > addr.BitLen() {
			continue
		}
		for _, i := range v.ips[netip.PrefixFrom(addr, bits).Masked()] {
			if i.Expires != 0 && i.Expires <= stamp/1000 {
				continue
			}
			if best.Source == "" || i.Severity != nil && (best.Severity == nil || *i.Severity > *best.Severity) {
				best = i
			}
		}
	}
	if best.Source == "" {
		return
	}
	x.mu.Lock()
	for n, r := range x.recent {
		if r.IP == ip && r.site == site {
			x.recent = append(x.recent[:n], x.recent[n+1:]...)
			break
		}
	}
	if len(x.recent) == 10 {
		x.recent = x.recent[1:]
	}
	x.recent = append(x.recent, intelVisit{indicator: best, IP: ip, Stamp: stamp, site: site})
	x.mu.Unlock()
	if best.Severity != nil && export != nil {
		export.enqueue(xdrHit{uid: uuid.NewString(), site: site, ip: ip, stamp: stamp, engine: "intel", rule: best.Source, action: "observe", severity: max(1, *best.Severity)})
	}
}

func (x *xdrIntel) status(site string, export bool) map[string]any {
	result := x.health.status()
	result["export"] = export
	x.mu.Lock()
	defer x.mu.Unlock()
	var matches []intelVisit
	for i := len(x.recent) - 1; i >= 0; i-- {
		m := x.recent[i]
		if m.site == site {
			matches = append(matches, m)
		}
	}
	result["matches"] = matches
	return result
}
