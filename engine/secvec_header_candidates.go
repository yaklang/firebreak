package engine

import (
	"strings"

	"github.com/yaklang/secvec"
)

// These are admission checks only. The ordinary SecVec candidate budget,
// confidence gates, exceptions and deployment mode still decide the action.
func hasCatalogReference(s string) bool {
	const qualifier = "information_schema."
	return len(s) > len(qualifier) && s[0]|0x20 == 'i' && strings.EqualFold(s[:len(qualifier)], qualifier)
}

func hasSQLValueCue(s string) bool {
	s = secvec.NumericSQLScoringView(strings.TrimSpace(s))
	if len(s) < 7 {
		return false
	}
	if s[0] < '0' || s[0] > '9' {
		// Admit only full-width digit heads to the numeric branch.
		if s[0] != 0xef || s[1] != 0xbc || s[2] < 0x90 || s[2] > 0x99 {
			return hasCatalogReference(s)
		}
	}
	// A numeric head followed by a separate keyword. Do not admit
	// decimal IDs, trace IDs, versions, or a bare comparison.
	i := strings.IndexAny(s, " \t")
	if i < 1 {
		return false
	}
	for _, c := range s[:i] {
		if (c < '0' || c > '9') && (c < '０' || c > '９') && c != '.' && c != '=' {
			return false
		}
	}
	tail := strings.TrimLeft(s[i:], " \t")
	j := strings.IndexAny(tail, " \t")
	if j < 2 {
		return false
	}
	word := tail[:j]
	return strings.EqualFold(word, "and") || strings.EqualFold(word, "or") || strings.EqualFold(word, "xor") ||
		strings.EqualFold(word, "order") || strings.EqualFold(word, "group") || strings.EqualFold(word, "union") || word[0] == 0xef
}

// Admit an explicit scanner product/version, never a product mention
// inside a browser's comment. Do not infer hostile intent from a UA.
func scannerProduct(s string) bool {
	product, version, found := strings.Cut(s, "/")
	if !found || len(version) == 0 || version[0] < '0' || version[0] > '9' {
		return false
	}
	for i := 1; i < len(version); i++ {
		if version[i] == '.' && i+1 < len(version) && version[i-1] != '.' {
			continue
		}
		if version[i] < '0' || version[i] > '9' {
			return false
		}
	}
	switch len(product) {
	case 4:
		return strings.EqualFold(product, "ffuf") || strings.EqualFold(product, "nmap")
	case 5:
		return strings.EqualFold(product, "nikto") || strings.EqualFold(product, "wfuzz")
	case 6:
		return strings.EqualFold(product, "sqlmap") || strings.EqualFold(product, "nuclei")
	case 7:
		return strings.EqualFold(product, "masscan")
	}
	return false
}

func rawSQLValueCue(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 7 {
		return false
	}
	c := v[0]
	if c == '%' || c == 0xef || (c >= '0' && c <= '9') {
		return hasSQLValueCue(decodeParamValueBounded(v))
	}
	return hasCatalogReference(v)
}

func needsSecVecHeader(key, value string) bool {
	if strings.EqualFold(key, "User-Agent") && scannerProduct(value) {
		return true
	}
	if strings.EqualFold(key, "Cookie") {
		for value != "" {
			var pair string
			pair, value, _ = strings.Cut(value, ";")
			if _, v, ok := strings.Cut(pair, "="); ok && rawSQLValueCue(v) {
				return true
			}
		}
		return false
	}
	return rawSQLValueCue(value)
}
