package honeypot

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

var headerTokenPattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// forbiddenHeaders are hard security boundaries. A package may choose any
// legal header name except these: credential/cookie headers, hop-by-hop and
// transport headers, response semantics, cache validators, proxy headers and
// browser security policies.
var forbiddenHeaders = map[string]bool{
	"authorization":                       true,
	"proxy-authorization":                 true,
	"cookie":                              true,
	"set-cookie":                          true,
	"www-authenticate":                    true,
	"proxy-authenticate":                  true,
	"connection":                          true,
	"keep-alive":                          true,
	"proxy-connection":                    true,
	"transfer-encoding":                   true,
	"te":                                  true,
	"trailer":                             true,
	"upgrade":                             true,
	"content-length":                      true,
	"host":                                true,
	"expect":                              true,
	"location":                            true,
	"refresh":                             true,
	"content-range":                       true,
	"range":                               true,
	"if-range":                            true,
	"accept-ranges":                       true,
	"content-type":                        true,
	"content-encoding":                    true,
	"content-disposition":                 true,
	"content-language":                    true,
	"content-location":                    true,
	"cache-control":                       true,
	"expires":                             true,
	"pragma":                              true,
	"etag":                                true,
	"last-modified":                       true,
	"vary":                                true,
	"forwarded":                           true,
	"content-security-policy":             true,
	"content-security-policy-report-only": true,
	"strict-transport-security":           true,
	"x-frame-options":                     true,
}

var forbiddenHeaderPrefixes = []string{
	"x-forwarded-",
	"x-firebreak-",
}

// ValidateHeaderName returns the canonical form of a legal, non-forbidden
// header name. The check is case-insensitive.
func ValidateHeaderName(name string) (string, error) {
	if err := ValidateRequestHeaderName(name); err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	lower := strings.ToLower(name)
	if forbiddenHeaders[lower] {
		return "", fmt.Errorf("Header %q 在禁止列表中", name)
	}
	for _, prefix := range forbiddenHeaderPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return "", fmt.Errorf("Header %q 使用了禁止前缀 %q", name, prefix)
		}
	}
	return http.CanonicalHeaderKey(name), nil
}

// ValidateRequestHeaderName checks only HTTP syntax. It is used for capture
// headers such as X-Forwarded-For, which are request metadata rather than an
// injection or trigger carrier.
func ValidateRequestHeaderName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("Header 名称不能为空")
	}
	if len(name) > 64 {
		return errors.New("Header 名称不能超过 64 个字符")
	}
	if !headerTokenPattern.MatchString(name) {
		return errors.New("Header 名称必须是 RFC 7230 token")
	}
	return nil
}

func validExtract(mode string) bool {
	switch mode {
	case "", "raw", "path", "auto", "regex":
		return true
	default:
		return false
	}
}

func validatePattern(pattern string) error {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return errors.New("regex 模式必须提供 pattern")
	}
	if len(pattern) > 256 {
		return errors.New("pattern 不能超过 256 个字符")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("pattern 编译失败：%w", err)
	}
	if re.NumSubexp() != 1 {
		return errors.New("pattern 必须恰好包含一个捕获组")
	}
	return nil
}

// ExtractCandidates returns the possible token values from a header value in
// priority order. The caller verifies each candidate with the token signer.
// An empty result means the value did not contain a token-shaped candidate.
func ExtractCandidates(value, mode, pattern string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	switch mode {
	case "", "raw":
		return dedupe([]string{value})
	case "path":
		return dedupe([]string{lastPathSegment(value)})
	case "auto":
		return dedupe([]string{value, lastPathSegment(value)})
	case "regex":
		re := cachedHeaderRegex(pattern)
		if re == nil {
			return nil
		}
		match := re.FindStringSubmatch(value)
		if len(match) < 2 {
			return nil
		}
		return dedupe([]string{strings.TrimSpace(match[1])})
	default:
		return nil
	}
}

var (
	headerRegexMu    sync.RWMutex
	headerRegexCache = make(map[string]*regexp.Regexp, 32)
)

func cachedHeaderRegex(pattern string) *regexp.Regexp {
	if pattern == "" || len(pattern) > 256 {
		return nil
	}
	headerRegexMu.RLock()
	re, ok := headerRegexCache[pattern]
	headerRegexMu.RUnlock()
	if ok {
		return re
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	headerRegexMu.Lock()
	if len(headerRegexCache) >= 256 {
		clear(headerRegexCache)
	}
	headerRegexCache[pattern] = compiled
	headerRegexMu.Unlock()
	return compiled
}

func lastPathSegment(value string) string {
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			value = u.EscapedPath()
		}
	}
	if i := strings.IndexByte(value, '?'); i >= 0 {
		value = value[:i]
	}
	if i := strings.IndexByte(value, '#'); i >= 0 {
		value = value[:i]
	}
	parts := strings.Split(value, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if segment := strings.TrimSpace(parts[i]); segment != "" {
			return segment
		}
	}
	return ""
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// validSitePath mirrors gateway.ValidSitePath without importing the gateway
// package (which would create a cycle once gateway imports honeypot).
func validSitePath(value string) bool {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || len(value) > 1024 ||
		strings.ContainsAny(value, " \\<>\",?#\r\n\t\x00") {
		return false
	}
	u, err := url.ParseRequestURI(value)
	return err == nil && !u.IsAbs() && u.Host == "" && !strings.HasPrefix(u.Path, "//") &&
		!strings.ContainsAny(u.Path, "\\\r\n\x00")
}

// ValidSitePath is the exported form used by gateway validation and the CLI.
func ValidSitePath(value string) bool { return validSitePath(value) }
