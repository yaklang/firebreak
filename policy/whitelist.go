package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

type WhitelistScope string

const (
	WhitelistScopeFullStack WhitelistScope = "full_stack"
	WhitelistScopeWAFOnly   WhitelistScope = "waf_only"

	MaxWhitelistGlobalCIDRs = 128
	MaxWhitelistRules       = 128
	MaxWhitelistRuleItems   = 32
)

type WhitelistRule struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Enabled     bool           `json:"enabled"`
	Scope       WhitelistScope `json:"scope,omitempty"`       // "full_stack" (default) | "waf_only"
	ClientCIDRs []string       `json:"clientCidrs,omitempty"` // optional source IPs/CIDRs
	Hosts       []string       `json:"hosts,omitempty"`       // optional normalized hosts; empty or "*" = all hosts
	Methods     []string       `json:"methods,omitempty"`     // optional HTTP methods; empty = all methods
	PathMatch   string         `json:"pathMatch,omitempty"`   // "" (any clean path) | "exact" | "prefix"
	Paths       []string       `json:"paths,omitempty"`       // normalized clean paths starting with "/"
	Remark      string         `json:"remark,omitempty"`
}

type WhitelistPolicy struct {
	Enabled     bool            `json:"enabled"`
	Revision    int64           `json:"revision"`
	GlobalCIDRs []string        `json:"globalCidrs"`
	Rules       []WhitelistRule `json:"rules"`
	UpdatedAt   time.Time       `json:"updatedAt,omitempty"`
	UpdatedBy   string          `json:"updatedBy,omitempty"`
}

func DefaultWhitelistPolicy() *WhitelistPolicy {
	return &WhitelistPolicy{
		Enabled:     true,
		Revision:    0,
		GlobalCIDRs: []string{},
		Rules:       []WhitelistRule{},
	}
}

func (r WhitelistRule) EffectiveScope() WhitelistScope {
	if r.Scope == WhitelistScopeWAFOnly {
		return WhitelistScopeWAFOnly
	}
	return WhitelistScopeFullStack
}

func parseWhitelistPrefix(raw string) (netip.Prefix, error) {
	item := strings.TrimSpace(raw)
	if item == "" {
		return netip.Prefix{}, errors.New("IP/CIDR 不能为空")
	}
	if strings.Contains(item, "/") {
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("无效 CIDR：%s", item)
		}
		addr := pfx.Addr().WithZone("").Unmap()
		return netip.PrefixFrom(addr, pfx.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(item)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("无效 IP：%s", item)
	}
	u := addr.Unmap()
	return netip.PrefixFrom(u, u.BitLen()), nil
}

func validateCleanWhitelistPath(p string) (string, error) {
	v := strings.TrimSpace(p)
	if v == "" || len(v) > 256 || v[0] != '/' {
		return "", errors.New("白名单路径必须以 / 开头且长度不超过 256")
	}
	if strings.ContainsAny(v, "?#;\\\x00\r\n\t") || strings.Contains(v, "//") {
		return "", fmt.Errorf("白名单路径不能包含查询串、分号、反斜杠或重复斜杠：%s", v)
	}
	lower := strings.ToLower(v)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%25") || strings.Contains(lower, "%00") || strings.Contains(lower, "%3b") {
		return "", fmt.Errorf("白名单路径不能包含编码分隔符或双重编码：%s", v)
	}
	for _, seg := range strings.Split(v, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("白名单路径不能包含相对目录段：%s", v)
		}
	}
	trimmed := v
	if len(trimmed) > 1 {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if path.Clean(trimmed) != trimmed {
		return "", fmt.Errorf("白名单路径必须为规范化路径：%s", v)
	}
	return trimmed, nil
}

func (w *WhitelistPolicy) Validate() error {
	if w == nil {
		return nil
	}
	if w.Revision < 0 {
		return errors.New("白名单版本号不能为负数")
	}
	if len(w.GlobalCIDRs) > MaxWhitelistGlobalCIDRs {
		return fmt.Errorf("全局放行 IP/CIDR 最多配置 %d 条", MaxWhitelistGlobalCIDRs)
	}
	for _, raw := range w.GlobalCIDRs {
		if _, err := parseWhitelistPrefix(raw); err != nil {
			return fmt.Errorf("全局白名单 %w", err)
		}
	}
	if len(w.Rules) > MaxWhitelistRules {
		return fmt.Errorf("白名单规则最多配置 %d 条", MaxWhitelistRules)
	}
	seenIDs := make(map[string]bool, len(w.Rules))
	for i, rule := range w.Rules {
		id := strings.TrimSpace(rule.ID)
		if id == "" || len(id) > 64 || seenIDs[id] {
			return fmt.Errorf("第 %d 条白名单规则 ID 无效或重复", i+1)
		}
		seenIDs[id] = true
		if len(strings.TrimSpace(rule.Name)) == 0 || len(rule.Name) > 120 {
			return fmt.Errorf("白名单规则 %s 名称长度需为 1–120 字符", id)
		}
		if !ValidRemark(rule.Remark) {
			return fmt.Errorf("白名单规则 %s 备注过长", id)
		}
		switch rule.Scope {
		case "", WhitelistScopeFullStack, WhitelistScopeWAFOnly:
		default:
			return fmt.Errorf("白名单规则 %s 作用域无效：%s", id, rule.Scope)
		}
		if len(rule.ClientCIDRs) > MaxWhitelistRuleItems || len(rule.Hosts) > MaxWhitelistRuleItems || len(rule.Paths) > MaxWhitelistRuleItems || len(rule.Methods) > 12 {
			return fmt.Errorf("白名单规则 %s 条件条目超出上限", id)
		}
		if len(rule.ClientCIDRs) == 0 && len(rule.Hosts) == 0 && len(rule.Paths) == 0 {
			return fmt.Errorf("白名单规则 %s 至少需指定 IP/CIDR、站点域名或路径之一", id)
		}
		for _, cidr := range rule.ClientCIDRs {
			if _, err := parseWhitelistPrefix(cidr); err != nil {
				return fmt.Errorf("白名单规则 %s：%w", id, err)
			}
		}
		for _, h := range rule.Hosts {
			ch := CanonicalHost(h)
			if ch == "" || (ch != "*" && len(ch) > 253) {
				return fmt.Errorf("白名单规则 %s 包含无效站点域名：%s", id, h)
			}
		}
		for _, m := range rule.Methods {
			switch strings.ToUpper(strings.TrimSpace(m)) {
			case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
			default:
				return fmt.Errorf("白名单规则 %s 包含不支持的 HTTP 方法：%s", id, m)
			}
		}
		switch rule.PathMatch {
		case "":
			if len(rule.Paths) > 0 {
				return fmt.Errorf("白名单规则 %s 配置了路径列表但未指定匹配方式 (exact/prefix)", id)
			}
		case "exact", "prefix":
			if len(rule.Paths) == 0 {
				return fmt.Errorf("白名单规则 %s 指定了 %s 但路径列表为空", id, rule.PathMatch)
			}
			for _, p := range rule.Paths {
				if _, err := validateCleanWhitelistPath(p); err != nil {
					return fmt.Errorf("白名单规则 %s：%w", id, err)
				}
			}
		default:
			return fmt.Errorf("白名单规则 %s 路径匹配方式仅支持 exact 或 prefix", id)
		}
	}
	return nil
}

type compiledWhitelistRule struct {
	id        string
	scope     WhitelistScope
	prefixes  []netip.Prefix
	anyHost   bool
	hosts     []string
	methods   []string
	pathMatch string
	paths     []string
}

// CompiledWhitelist provides lock-free, <50ns zero-allocation P0 request matching
// with strict anti-parser-differential path normalization.
type CompiledWhitelist struct {
	enabled        bool
	revision       int64
	globalPrefixes []netip.Prefix
	rules          []compiledWhitelistRule
}

func CompileWhitelist(w *WhitelistPolicy) (*CompiledWhitelist, error) {
	if w == nil {
		return nil, nil
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	out := &CompiledWhitelist{
		enabled:  w.Enabled,
		revision: w.Revision,
	}
	if !w.Enabled {
		return out, nil
	}
	for _, raw := range w.GlobalCIDRs {
		pfx, err := parseWhitelistPrefix(raw)
		if err != nil {
			return nil, err
		}
		out.globalPrefixes = append(out.globalPrefixes, pfx)
	}
	for _, rule := range w.Rules {
		if !rule.Enabled {
			continue
		}
		cr := compiledWhitelistRule{
			id:        strings.TrimSpace(rule.ID),
			scope:     rule.EffectiveScope(),
			pathMatch: rule.PathMatch,
		}
		for _, cidr := range rule.ClientCIDRs {
			pfx, err := parseWhitelistPrefix(cidr)
			if err != nil {
				return nil, err
			}
			cr.prefixes = append(cr.prefixes, pfx)
		}
		for _, h := range rule.Hosts {
			ch := CanonicalHost(h)
			if ch == "*" {
				cr.anyHost = true
			} else if ch != "" {
				cr.hosts = append(cr.hosts, ch)
			}
		}
		if len(rule.Hosts) == 0 {
			cr.anyHost = true
		}
		for _, m := range rule.Methods {
			cr.methods = append(cr.methods, strings.ToUpper(strings.TrimSpace(m)))
		}
		for _, p := range rule.Paths {
			cp, err := validateCleanWhitelistPath(p)
			if err != nil {
				return nil, err
			}
			cr.paths = append(cr.paths, cp)
		}
		out.rules = append(out.rules, cr)
	}
	return out, nil
}

// StrictCanonicalRequestPath validates an incoming request URI/escaped path against
// Tomcat matrix (;), IIS backslash (\), double-encoding (%25), encoded slash (%2f/%5c),
// null bytes, duplicate slashes, and dot-dot traversal before allowing P0 path matching.
func StrictCanonicalRequestPath(rawURIOrPath string) (string, bool) {
	if rawURIOrPath == "" {
		return "", false
	}
	rawPath, _, _ := strings.Cut(rawURIOrPath, "?")
	rawPath, _, _ = strings.Cut(rawPath, "#")
	if rawPath == "" || rawPath[0] != '/' || len(rawPath) > 2048 {
		return "", false
	}
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c <= 0x1f || c == 0x7f || c == ';' || c == '\\' {
			return "", false
		}
		if c == '/' && i+1 < len(rawPath) && rawPath[i+1] == '/' {
			return "", false
		}
		if c == '%' {
			if i+2 >= len(rawPath) {
				return "", false
			}
			b1 := rawPath[i+1] | 0x20
			b2 := rawPath[i+2]
			b2Lower := b2 | 0x20
			// Reject %2f (/), %5c (\), %25 (%), %00 (NUL), %3b (;)
			if (b1 == '2' && (b2Lower == 'f' || b2 == '5')) ||
				(b1 == '5' && b2Lower == 'c') ||
				(b1 == '0' && b2 == '0') ||
				(b1 == '3' && b2Lower == 'b') {
				return "", false
			}
		}
	}
	decoded := rawPath
	if strings.IndexByte(rawPath, '%') >= 0 {
		var err error
		decoded, err = url.PathUnescape(rawPath)
		if err != nil {
			return "", false
		}
	}
	for i := 0; i < len(decoded); i++ {
		c := decoded[i]
		if c <= 0x1f || c == 0x7f || c == ';' || c == '\\' {
			return "", false
		}
		if c == '/' && i+1 < len(decoded) && decoded[i+1] == '/' {
			return "", false
		}
	}
	// Reject any "." or ".." path segment without heap allocation
	segStart := 1
	for i := 1; i <= len(decoded); i++ {
		if i == len(decoded) || decoded[i] == '/' {
			seg := decoded[segStart:i]
			if seg == "." || seg == ".." {
				return "", false
			}
			segStart = i + 1
		}
	}
	if len(decoded) > 1 && decoded[len(decoded)-1] == '/' {
		decoded = decoded[:len(decoded)-1]
	}
	return decoded, true
}

func matchPrefixList(prefixes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// Match evaluates whether a request matches the P0 WhitelistPolicy.
func (cw *CompiledWhitelist) Match(clientIP, host, method, rawURIOrPath string) (matched bool, scope WhitelistScope, ruleID string) {
	if cw == nil || !cw.enabled {
		return false, "", ""
	}
	var addr netip.Addr
	if ipStr := strings.TrimSpace(clientIP); ipStr != "" {
		if parsed, err := netip.ParseAddr(ipStr); err == nil {
			addr = parsed.WithZone("").Unmap()
		}
	}
	if len(cw.globalPrefixes) > 0 && matchPrefixList(cw.globalPrefixes, addr) {
		return true, WhitelistScopeFullStack, "global-cidr"
	}
	if len(cw.rules) == 0 {
		return false, "", ""
	}

	var canonHost string
	hostComputed := false
	var upperMethod string
	var cleanPath string
	pathChecked := false
	pathValid := false

	// Evaluate full_stack rules priority-first, or preserve rule order while upgrading scope if multiple match.
	var bestScope WhitelistScope
	var bestID string
	for i := range cw.rules {
		r := &cw.rules[i]
		if len(r.prefixes) > 0 && !matchPrefixList(r.prefixes, addr) {
			continue
		}
		if !r.anyHost {
			if !hostComputed {
				canonHost = CanonicalHost(host)
				hostComputed = true
			}
			if !slices.Contains(r.hosts, canonHost) {
				continue
			}
		}
		if len(r.methods) > 0 {
			if upperMethod == "" {
				upperMethod = strings.ToUpper(strings.TrimSpace(method))
			}
			if !slices.Contains(r.methods, upperMethod) {
				continue
			}
		}
		if r.pathMatch != "" {
			if !pathChecked {
				cleanPath, pathValid = StrictCanonicalRequestPath(rawURIOrPath)
				pathChecked = true
			}
			if !pathValid {
				continue
			}
			pathHit := false
			for _, target := range r.paths {
				if r.pathMatch == "exact" {
					if cleanPath == target {
						pathHit = true
						break
					}
				} else if r.pathMatch == "prefix" {
					if target == "/" || cleanPath == target || (len(cleanPath) > len(target) && cleanPath[len(target)] == '/' && strings.HasPrefix(cleanPath, target)) {
						pathHit = true
						break
					}
				}
			}
			if !pathHit {
				continue
			}
		}
		if r.scope == WhitelistScopeFullStack {
			return true, WhitelistScopeFullStack, r.id
		}
		if bestID == "" {
			bestScope = r.scope
			bestID = r.id
		}
	}
	if bestID != "" {
		return true, bestScope, bestID
	}
	return false, "", ""
}
