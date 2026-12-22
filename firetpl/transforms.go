package firetpl

import (
	"encoding/base64"
	"html"
	"net/url"
	"path"
	"strings"
)

var supportedTransforms = map[string]bool{
	"url_decode":                     true,
	"url_decode_twice":               true,
	"html_entity_decode":             true,
	"lowercase":                      true,
	"sql_comments_strip":             true,
	"lowercase_sql_comments_strip":   true,
	"compress_whitespace":            true,
	"path_clean":                     true,
	"base64_decode":                  true,
}

func IsSupportedTransform(name string) bool {
	return supportedTransforms[strings.ToLower(strings.TrimSpace(name))]
}

// TransformNeedsNormalizedPrefilter returns true when any transform can reveal
// ASCII tokens that did not appear literally on the wire (e.g., %2e -> ., /*...*/ strip).
func TransformNeedsNormalizedPrefilter(transforms []string) bool {
	for _, raw := range transforms {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "url_decode", "url_decode_twice", "html_entity_decode", "path_clean":
			return true
		}
	}
	return false
}

// TransformOpaqueToRawPrefilter returns true for transforms like base64_decode or
// sql_comments_strip that can assemble substrings spanning wire tokens (e.g. UNI/**/ON),
// where raw/URL-decoded prefiltering cannot guarantee zero false negatives unless an
// explicit wire-level fast_pattern is also provided.
func TransformOpaqueToRawPrefilter(transforms []string) bool {
	for _, raw := range transforms {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "base64_decode", "sql_comments_strip", "lowercase_sql_comments_strip", "compress_whitespace":
			return true
		}
	}
	return false
}

func ApplyTransforms(input string, transforms []string) (string, []string) {
	if input == "" || len(transforms) == 0 {
		return input, nil
	}
	out := input
	applied := make([]string, 0, len(transforms))
	for _, name := range transforms {
		normName := strings.ToLower(strings.TrimSpace(name))
		next := applySingleTransform(out, normName)
		if next != out {
			applied = append(applied, normName)
			out = next
		}
	}
	return out, applied
}

func applySingleTransform(s, name string) string {
	switch name {
	case "url_decode":
		return decodeURLPasses(s, 1)
	case "url_decode_twice":
		return decodeURLPasses(s, 3)
	case "html_entity_decode":
		if !strings.ContainsAny(s, "&;") {
			return s
		}
		return html.UnescapeString(s)
	case "lowercase":
		return strings.ToLower(s)
	case "sql_comments_strip":
		return stripSQLComments(s)
	case "lowercase_sql_comments_strip":
		return stripSQLComments(strings.ToLower(s))
	case "compress_whitespace":
		return compressWhitespace(s)
	case "path_clean":
		if s == "" {
			return s
		}
		cleaned := path.Clean(strings.ReplaceAll(s, "\\", "/"))
		if strings.HasSuffix(s, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		return cleaned
	case "base64_decode":
		trimmed := strings.TrimSpace(s)
		if len(trimmed) < 4 {
			return s
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) > 0 {
				return string(decoded)
			}
		}
		return s
	default:
		return s
	}
}

func decodeURLPasses(s string, maxPasses int) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	for i := 0; i < maxPasses; i++ {
		decoded, err := url.QueryUnescape(s)
		if err != nil {
			// Fall back to permissive %XX replacement if an attacker injects malformed
			// trailing % sequences alongside valid encodings (WAF evasion technique).
			decoded = permissivePercentDecode(s)
		}
		if decoded == s {
			break
		}
		s = decoded
		if !strings.ContainsAny(s, "%+") {
			break
		}
	}
	return s
}

func permissivePercentDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			b.WriteByte(' ')
			changed = true
			continue
		}
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(c)
	}
	if !changed {
		return s
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// stripSQLComments collapses inline /*!...*/ or /**/ comments (common SQLi WAF
// evasion like SEL/**/ECT or UNI/*!50000ON*/ SELECT) while keeping /*!version ...*/ content.
func stripSQLComments(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				b.WriteString(s[i:])
				break
			}
			inner := s[i+2 : i+2+end]
			// Preserve conditional MySQL comment payload /*!12345 SELECT */ -> SELECT
			if strings.HasPrefix(inner, "!") {
				trimmed := inner[1:]
				j := 0
				for j < len(trimmed) && trimmed[j] >= '0' && trimmed[j] <= '9' {
					j++
				}
				b.WriteByte(' ')
				b.WriteString(strings.TrimSpace(trimmed[j:]))
				b.WriteByte(' ')
			} else if b.Len() > 0 && i+2+end+2 < len(s) {
				b.WriteByte(' ')
			}
			i += 2 + end + 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func compressWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}
