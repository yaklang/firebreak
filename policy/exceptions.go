package policy

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

const ExceptionCapability = "http-body-exceptions/v1"

type ExceptionSite struct {
	Enabled bool     `json:"enabled"`
	Paths   []string `json:"paths"`
}
type ExceptionPolicy struct {
	Revision int64                    `json:"revision"`
	Sites    map[string]ExceptionSite `json:"sites"`
}

var exceptionHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
var exceptionPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]+$`)

func CanonicalHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}
func (p ExceptionPolicy) Validate() error {
	if p.Revision < 0 || len(p.Sites) > 128 {
		return errors.New("例外版本无效或站点超过 128 个")
	}
	for host, site := range p.Sites {
		if host == "" || len(host) > 253 || CanonicalHost(host) != host {
			return errors.New("需要规范的站点域名或 IP")
		}
		if _, err := netip.ParseAddr(host); err != nil {
			for _, label := range strings.Split(host, ".") {
				if len(label) > 63 || !exceptionHostLabel.MatchString(label) {
					return errors.New("站点域名无效")
				}
			}
		}
		if len(site.Paths) == 0 || len(site.Paths) > 24 {
			return errors.New("每个站点需要 1–24 个精确路径")
		}
		for i, value := range site.Paths {
			if len(value) > 256 || !exceptionPath.MatchString(value) || path.Clean(value) != value || slices.Contains(site.Paths[:i], value) {
				return errors.New("需要不含通配符、查询串或重复项的精确路径")
			}
		}
	}
	return nil
}
func (p *ExceptionPolicy) Matches(host, method, escapedPath string) bool {
	if p == nil || method != "POST" {
		return false
	}
	site, ok := p.Sites[CanonicalHost(host)]
	if !ok || !site.Enabled {
		return false
	}
	escapedPath, _, _ = strings.Cut(escapedPath, "?")
	// Match encoded unreserved characters, but never turn an encoded path separator into a route.
	if strings.Contains(strings.ToLower(escapedPath), "%2f") {
		return false
	}
	decoded, err := url.PathUnescape(escapedPath)
	return err == nil && slices.Contains(site.Paths, decoded)
}

// FilterMatches also handles legacy reports and queued deliveries. Mixed raw/body
// matches without metadata provenance cannot be used to attribute an attack.
func (p *ExceptionPolicy) FilterMatches(input []Match) []Match {
	if p == nil || len(p.Sites) == 0 {
		return input
	}
	out := make([]Match, 0, len(input))
	for _, m := range input {
		if p.Matches(m.Sample.Host, m.Sample.Method, m.Sample.Path) {
			if !m.MetadataOnly && !legacyMetadataMatch(m) {
				continue
			}
			v := m.Sample
			cleanPath, _, _ := strings.Cut(v.Path, "?")
			m.Sample = Sample{IP: v.IP, Host: CanonicalHost(v.Host), Method: v.Method, Path: cleanPath}
			m.Evidence = nil
			m.EvidenceID = ""
			m.MetadataOnly = true
			m.Reason = m.RuleID
			m.Diagnostics = Diagnostics{}
		}
		out = append(out, m)
	}
	return out
}
func legacyMetadataMatch(m Match) bool {
	if len(m.Evidence) == 0 {
		return false
	}
	ev, err := DecodeHTTPEvidence(m.Evidence)
	if err != nil || len(ev.MatchForensics.MatchedClauses) == 0 {
		return false
	}
	for _, cl := range ev.MatchForensics.MatchedClauses {
		switch cl.Part {
		case "path", "query", "header", "method", "host", "status_code":
		default:
			return false
		}
	}
	return true
}
