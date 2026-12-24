package community

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

// nil means capture only. The script cannot nominate an address or set a TTL.
type trapPolicy struct {
	Minutes int      `json:"minutes"`
	Signals []string `json:"signals"`
}

// Report-based rules and field-based legacy rules cannot be mixed.
// Existing rules retain their original narrower meaning on upgrade.
var reportSignals = map[string]string{"anomaly": "异常行为", "credential": "认证尝试", "high": "高风险上报"}

func (p *trapPolicy) validate() error {
	if p == nil {
		return nil
	}
	if p.Minutes < 1 || p.Minutes > 43200 || len(p.Signals) == 0 || len(p.Signals) > len(signalNames) {
		return errors.New("请选择触发线索，自动封禁时长为 1 分钟至 30 天")
	}
	allowed := reportSignals
	if p.legacy() {
		allowed = signalNames
	}
	for i, label := range p.Signals {
		if allowed[label] == "" || slices.Contains(p.Signals[:i], label) {
			return errors.New("请核对敏感线索类型")
		}
	}
	return nil
}
func (p *trapPolicy) legacy() bool {
	return p != nil && len(p.Signals) > 0 && signalNames[p.Signals[0]] != ""
}
func (p *trapPolicy) equal(q *trapPolicy) bool {
	if p == nil || q == nil {
		return p == q
	}
	return p.Minutes == q.Minutes && slices.Equal(p.Signals, q.Signals)
}
func (d *managedDecoys) clearBase(ctx context.Context, c contracts.Policy) error {
	if v := d.route.Load(); v != nil && v.plan == manualKey(c) && v.base.Auto != nil {
		return d.saveRoutes(ctx, v.plan, v.site, v.mounts, mount{})
	}
	return nil
}

// Enforce on the current response only once the normal IP list has committed.
// A concurrent second hit can neither extend an existing rule nor replace an allow.
func (s *server) trapBan(v *routeSet, c *trapCapture, p *trapPolicy) string {
	ip, err := netip.ParseAddr(c.IP)
	if err != nil || !ip.Unmap().IsGlobalUnicast() {
		return "local"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	s.access.write.Lock()
	defer s.access.write.Unlock()
	state := s.access.state.Load()
	if state == nil || state.site != c.Site || v != s.decoys.route.Load() || v.site != "" && v.site != c.Site {
		return "changed"
	}
	if entry, ok := s.access.match(c.Site, c.IP); ok {
		if entry.rule.Kind == "allow" {
			return "allow"
		}
		c.Expires = entry.rule.Expires
		return "covered"
	}
	if ctx.Err() != nil {
		return "failed"
	}
	reason := c.Name + " · " + strings.Join(c.Matched, "、") + " · " + strings.TrimPrefix(c.MountPath, "/.well-known/firebreak-decoy/")
	if r := []rune(reason); len(r) > 120 {
		reason = string(r[:119]) + "…"
	}
	q := accessEdit{Action: "add", Kind: "deny", Source: "trap-auto", Address: c.IP, Minutes: p.Minutes, Reason: reason}
	if _, err = s.applyAccess(ctx, c.Site, q, "蜜罐联动"); err != nil {
		return "failed"
	}
	entry, _ := s.access.match(c.Site, c.IP)
	c.Expires = entry.rule.Expires
	return "banned"
}
func (d *managedDecoys) decide(v *routeSet, m mount, c *trapCapture, r trapResult) {
	observed := map[string]bool{}
	for _, report := range r.Reports {
		if reportSignals[report.Kind] != "" {
			observed[report.Kind] = true
		}
		switch strings.ToLower(report.Fields["severity"]) {
		case "high", "critical":
			observed["high"] = true
		}
	}
	c.Important = len(observed) > 0
	if !c.Important {
		return
	}
	if m.Auto == nil {
		c.Decision = "此路径在触发时仅记录线索"
		return
	}
	for _, key := range m.Auto.Signals {
		if observed[key] {
			c.Matched = append(c.Matched, reportSignals[key])
		} else if r.sensitive() && slices.Contains(c.Signals, key) {
			c.Matched = append(c.Matched, key)
		}
	}
	if len(c.Matched) == 0 {
		c.Decision = "脚本上报的线索不在封禁条件中"
	} else if d.ban != nil {
		c.Disposition = d.ban(v, c, m.Auto)
	} else {
		c.Disposition = "failed"
	}
}
