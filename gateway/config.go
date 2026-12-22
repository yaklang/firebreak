// Package gateway builds a single-site handler without opening listeners.
package gateway

import (
	"errors"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/contracts"
)

func host(s string) string {
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return ""
		}
		s = h
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return ""
		}
		for _, b := range part {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return ""
			}
		}
	}
	return s
}

func Normalize(c contracts.Policy) (contracts.Policy, error) {
	c.Site = host(c.Site)
	if c.Site == "" {
		return c, errors.New("需要单个明确的域名或 IP")
	}
	switch c.Mode {
	case contracts.Honeypot:
		if c.Origin != "" || c.Enforce || c.DecoyPath != "" {
			return c, errors.New("独立蜜罐不能配置上游、阻断或额外诱导路径")
		}
	case contracts.WAF:
		u, err := url.Parse(c.Origin)
		if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || host(u.Host) == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" {
			return c, errors.New("需要单个 HTTP 或 HTTPS 上游地址，不含账号、路径或参数")
		}
		if d := c.DecoyPath; d != "" {
			// Reserve a new namespace, never take over existing SEO or application paths.
			if !strings.HasPrefix(d, "/.well-known/firebreak-decoy/") || path.Clean(d) != d || strings.ContainsAny(d, "?#%\\ \t\r\n") || len(d) > 128 {
				return c, errors.New("诱导路径须位于 /.well-known/firebreak-decoy/ 下")
			}
		}
	default:
		return c, errors.New("模式须为 waf 或 honeypot")
	}
	return c, nil
}
