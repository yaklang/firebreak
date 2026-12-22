package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const BlacklistCapability = "site-blacklist/v1"
const MaxBlacklistEntries = 512

// AllSites must be explicit. An empty website selection never expands to the fleet.
type BlacklistRule struct {
	ID        string     `json:"id"`
	CIDR      string     `json:"cidr"`
	AllSites  bool       `json:"allSites"`
	Hosts     []string   `json:"hosts"`
	Enabled   bool       `json:"enabled"`
	Reason    string     `json:"reason"`
	Source    string     `json:"source"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	UpdatedAt time.Time  `json:"updatedAt"`
	UpdatedBy string     `json:"updatedBy"`
}
type BlacklistPolicy struct {
	Revision int64           `json:"revision"`
	Rules    []BlacklistRule `json:"rules"`
}
type BlacklistStat struct {
	Blocked  uint64    `json:"blocked"`
	Observed uint64    `json:"observed"`
	LastAt   time.Time `json:"lastAt"`
}

func (r BlacklistRule) Active(now time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || now.Before(*r.ExpiresAt))
}
func (r BlacklistRule) Covers(host string) bool {
	return r.AllSites || slices.Contains(r.Hosts, CanonicalHost(host))
}
func ValidAccessHost(host string) bool {
	if host == "" || len(host) > 253 || CanonicalHost(host) != host {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) > 63 || !exceptionHostLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func AccessPrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || p.Addr().Is4In6() || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("请使用有效 IP 或规范网段 %q", raw)
	}
	return p, nil
}

type CompiledBlacklist struct {
	byPrefix map[netip.Prefix][]BlacklistRule
	lengths  []int
}

func CompileBlacklist(b *BlacklistPolicy) (*CompiledBlacklist, error) {
	if b == nil {
		return nil, nil
	}
	if b.Revision < 0 || len(b.Rules) > MaxBlacklistEntries {
		return nil, errors.New("黑名单版本无效或超过 512 条")
	}
	out := &CompiledBlacklist{byPrefix: make(map[netip.Prefix][]BlacklistRule)}
	seen := make(map[string]bool)
	for _, r := range b.Rules {
		if r.ID == "" || len(r.ID) > 64 || seen[r.ID] || strings.TrimSpace(r.Reason) == "" || len(r.Reason) > 320 {
			return nil, errors.New("黑名单 ID 重复、缺少原因或原因过长")
		}
		seen[r.ID] = true
		p, err := AccessPrefix(r.CIDR)
		if err != nil {
			return nil, err
		}
		if (len(r.Hosts) == 0) != r.AllSites || len(r.Hosts) > 32 {
			return nil, errors.New("请选择 1–32 个网站，或明确指定全部网站")
		}
		for i, h := range r.Hosts {
			if !ValidAccessHost(h) || slices.Contains(r.Hosts[:i], h) {
				return nil, errors.New("网站域名无效或重复")
			}
		}
		if !r.Enabled {
			continue
		}
		out.byPrefix[p] = append(out.byPrefix[p], r)
		if !slices.Contains(out.lengths, p.Bits()) {
			out.lengths = append(out.lengths, p.Bits())
		}
	}
	slices.Sort(out.lengths)
	slices.Reverse(out.lengths)
	return out, nil
}
func (b *CompiledBlacklist) Match(ip, host string, now time.Time) string {
	if b == nil || len(b.lengths) == 0 {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.WithZone("").Unmap()
	for _, n := range b.lengths {
		if n > addr.BitLen() {
			continue
		}
		for _, rule := range b.byPrefix[netip.PrefixFrom(addr, n).Masked()] {
			if rule.Active(now) && rule.Covers(host) {
				return rule.ID
			}
		}
	}
	return ""
}
func (r BlacklistRule) overlapsSites(hosts []string) bool {
	if r.AllSites || len(hosts) == 0 {
		return true
	}
	for _, h := range hosts {
		if h == "*" || r.Covers(h) {
			return true
		}
	}
	return false
}

// A deny covers every method and path, so even a single matching full-stack
// exception is a conflict. WAF-only exemptions still pass the deny check.
func CheckAccessConflicts(b *BlacklistPolicy, w *WhitelistPolicy, now time.Time) error {
	if b == nil {
		return nil
	}
	for i, r := range b.Rules {
		if !r.Active(now) {
			continue
		}
		ip, err := AccessPrefix(r.CIDR)
		if err != nil {
			return err
		}
		for _, other := range b.Rules[:i] {
			if !other.Active(now) || !r.overlapsSites(other.Hosts) {
				continue
			}
			op, _ := AccessPrefix(other.CIDR)
			if ip.Overlaps(op) {
				return fmt.Errorf("%s 与同一网站的黑名单 %s 重叠", r.CIDR, other.CIDR)
			}
		}
		if w == nil || !w.Enabled {
			continue
		}
		overlap := func(cidrs []string) bool {
			for _, v := range cidrs {
				p, err := parseWhitelistPrefix(v)
				if err == nil && ip.Overlaps(p) {
					return true
				}
			}
			return false
		}
		if overlap(w.GlobalCIDRs) {
			return fmt.Errorf("%s 与全局 IP 白名单冲突", r.CIDR)
		}
		for _, a := range w.Rules {
			if a.Enabled && a.EffectiveScope() == WhitelistScopeFullStack && r.overlapsSites(a.Hosts) && (len(a.ClientCIDRs) == 0 || overlap(a.ClientCIDRs)) {
				return fmt.Errorf("%s 与全栈放行「%s」冲突", r.CIDR, a.Name)
			}
		}
	}
	return nil
}
