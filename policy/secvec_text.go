package policy

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// SecVecTextField is a standalone WAF hint about how the application
// consumes a particular field. Only declare fields that are rendered as
// plain text with output escaping and no further decoding or evaluation.
type SecVecTextField struct {
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Source string `json:"source"` // query or json
	Name   string `json:"name"`
}

var textFieldKey = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

// IsTextFieldName excludes navigation, code and event contexts even
// when a field was accidentally marked as a display field.
func IsTextFieldName(name string) bool {
	if !textFieldKey.MatchString(name) {
		return false
	}
	k := strings.ToLower(name)
	if strings.HasPrefix(k, "on") || strings.HasPrefix(k, "script") || strings.HasSuffix(k, "script") {
		return false
	}
	for _, term := range []string{"href", "link", "url", "uri", "src", "redirect", "target", "return", "next", "callback", "action", "handler", "html", "style", "code", "template", "eval", "query", "command", "filter", "location", "path", "destination"} {
		if strings.Contains(k, term) {
			return false
		}
	}
	return k != "to" && k != "dest" && k != "js" && k != "css" && k != "sql" && k != "constructor" && k != "prototype"
}

func validateLocalTextFields(fields []SecVecTextField) error {
	if len(fields) > 128 {
		return errors.New("SecVec 本地纯文本字段最多 128 个")
	}
	for i, f := range fields {
		if !IsTextFieldName(f.Name) || slices.Contains(fields[:i], f) ||
			!(f.Source == "query" && f.Method == "GET" || f.Source == "json" && (f.Method == "POST" || f.Method == "PUT" || f.Method == "PATCH")) {
			return errors.New("SecVec 纯文本字段需要唯一的 GET 查询参数或 JSON 写入字段")
		}
		// Share the canonical host and exact path checks with site rules.
		scope := ExceptionPolicy{Sites: map[string]ExceptionSite{f.Host: {Paths: []string{f.Path}}}}
		if err := scope.Validate(); err != nil {
			return err
		}
	}
	return nil
}
