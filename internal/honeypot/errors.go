// Package honeypot implements the fixed-filesystem, Yak-powered decoy runtime
// shared by FireBreak Edge, Core previews and the firebreakdev CLI.
package honeypot

import (
	"fmt"
	"strings"
)

// Issue is one validation problem. Codes are stable and are surfaced to the
// authoring UI, the CLI and the AI prompt.
type Issue struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func issue(code, field, message string) Issue {
	return Issue{Code: code, Field: field, Message: message}
}

func (i Issue) Error() string {
	if i.Field == "" {
		return i.Code + ": " + i.Message
	}
	return i.Code + " (" + i.Field + "): " + i.Message
}

func issuesError(issues []Issue) error {
	if len(issues) == 0 {
		return nil
	}
	parts := make([]string, 0, len(issues))
	for _, item := range issues {
		parts = append(parts, item.Error())
	}
	return fmt.Errorf("honeypot validation failed: %s", strings.Join(parts, "; "))
}
