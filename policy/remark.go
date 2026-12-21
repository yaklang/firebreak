package policy

import (
	"strings"
	"unicode/utf8"
)

func ValidRemark(remark string) bool {
	return len(remark) <= 4000 && utf8.ValidString(remark) &&
		utf8.RuneCountInString(remark) <= 1000 && !strings.ContainsRune(remark, 0)
}
