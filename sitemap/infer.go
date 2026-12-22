package sitemap

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	minUnixSec int64 = 1262304000    // 2010-01-01T00:00:00Z
	maxUnixSec int64 = 2524608000    // 2050-01-01T00:00:00Z
	minUnixMS  int64 = 1262304000000 // 2010-01-01T00:00:00Z in ms
	maxUnixMS  int64 = 2524608000000 // 2050-01-01T00:00:00Z in ms
)

// InferValueType classifies a decoded parameter or segment value deterministically in linear time.
func InferValueType(raw string) ParamType {
	v := strings.TrimSpace(raw)
	if v == "" {
		return TypeString
	}
	if v == "true" || v == "false" {
		return TypeBool
	}
	if isUUID(v) {
		return TypeUUID
	}
	if isISODatetime(v) {
		return TypeISODatetime
	}
	if isDateLiteral(v) {
		return TypeDate
	}
	if isFixedHexHash(v) {
		return TypeHash
	}
	if isSignedInt(v) {
		if len(v) == 10 && v[0] != '-' {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && ts >= minUnixSec && ts <= maxUnixSec {
				return TypeTimestampS
			}
		}
		if len(v) == 13 && v[0] != '-' {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && ts >= minUnixMS && ts <= maxUnixMS {
				return TypeTimestampMS
			}
		}
		if len(v) <= 18 {
			return TypeInt
		}
		return TypeString
	}
	if isDecimal(v) {
		return TypeDecimal
	}
	if isAlnumID(v) {
		return TypeAlnumID
	}
	return TypeString
}

// ShouldAutoGeneralizeSegment returns true when a path block should immediately fold into a typed placeholder.
func ShouldAutoGeneralizeSegment(raw string) (bool, ParamType, string) {
	t := InferValueType(raw)
	switch t {
	case TypeInt:
		return true, t, "{int}"
	case TypeTimestampS, TypeTimestampMS:
		return true, t, "{timestamp}"
	case TypeUUID:
		return true, t, "{uuid}"
	case TypeHash:
		return true, t, "{hash}"
	case TypeDate:
		return true, t, "{date}"
	default:
		return false, t, raw
	}
}

func DominantType(hist map[ParamType]uint64) (ParamType, float64) {
	if len(hist) == 0 {
		return TypeString, 0
	}
	var total uint64
	var bestType ParamType = TypeString
	var bestCount uint64
	for k, n := range hist {
		total += n
		if n > bestCount || (n == bestCount && k < bestType) {
			bestType = k
			bestCount = n
		}
	}
	if total == 0 {
		return TypeString, 0
	}
	return bestType, float64(bestCount) / float64(total)
}

// RedactSample masks potentially sensitive tokens and limits sample length safely.
func RedactSample(raw string, t ParamType) string {
	s := strings.TrimSpace(raw)
	if strings.ContainsRune(s, 0) {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if strings.Count(s, ".") == 2 && len(s) > 36 && strings.HasPrefix(s, "eyJ") {
		return "jwt_***"
	}
	if t == TypeString && len(s) > 48 {
		return clipRunes(s, 48) + "…"
	}
	return clipRunes(s, 96)
}

func clipRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

func isSignedInt(s string) bool {
	start := 0
	if strings.HasPrefix(s, "-") {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > start
}

func isDecimal(s string) bool {
	dot := -1
	start := 0
	if strings.HasPrefix(s, "-") {
		start = 1
	}
	if len(s)-start < 3 {
		return false
	}
	digits := 0
	for i := start; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if dot >= 0 || i == start || i == len(s)-1 {
				return false
			}
			dot = i
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		digits++
	}
	return dot > 0 && digits >= 2 && len(s) <= 24
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !isHexByte(c) {
			return false
		}
	}
	return true
}

func isFixedHexHash(s string) bool {
	if len(s) != 32 && len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

func isDateLiteral(s string) bool {
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		return validYMD(s[0:4], s[5:7], s[8:10])
	}
	if len(s) == 8 && isSignedInt(s) {
		return validYMD(s[0:4], s[4:6], s[6:8])
	}
	return false
}

func validYMD(yStr, mStr, dStr string) bool {
	y, err1 := strconv.Atoi(yStr)
	m, err2 := strconv.Atoi(mStr)
	d, err3 := strconv.Atoi(dStr)
	return err1 == nil && err2 == nil && err3 == nil && y >= 1970 && y <= 2099 && m >= 1 && m <= 12 && d >= 1 && d <= 31
}

func isISODatetime(s string) bool {
	if len(s) < 19 || len(s) > 40 {
		return false
	}
	if s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
		return false
	}
	return validYMD(s[0:4], s[5:7], s[8:10]) && isSignedInt(s[11:13]) && isSignedInt(s[14:16]) && isSignedInt(s[17:19])
}

func isAlnumID(s string) bool {
	if len(s) < 8 || len(s) > 40 {
		return false
	}
	hasLetter, hasDigit := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			hasLetter = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
