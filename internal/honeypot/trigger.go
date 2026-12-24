package honeypot

import (
	"net/http"
	"net/url"
	"strings"
)

type TriggerResult struct {
	Token      string
	Payload    TokenPayload
	Source     string // path | header
	Subpath    string
	HeaderName string
	// InvalidPath is true when the request path is inside the reserved decoy
	// namespace but the token is missing, invalid or expired. The gateway must
	// answer with a decoy 404 instead of forwarding to the real origin.
	InvalidPath bool
}

// ExtractToken only reads the path and configured headers. The request body is
// never inspected; this is a type-level guarantee because the function has no
// access to the body.
func ExtractToken(request *http.Request, binding Binding, store *Store, edgeID string) TriggerResult {
	if request == nil || store == nil {
		return TriggerResult{}
	}
	path := request.URL.EscapedPath()
	base := strings.TrimSuffix(binding.Router.BasePath, "/")
	if base != "" && path == base {
		return TriggerResult{InvalidPath: true}
	}
	if base != "" && strings.HasPrefix(path, base+"/") {
		rest := strings.TrimPrefix(path, base+"/")
		token := rest
		subpath := "/"
		if index := strings.IndexByte(rest, '/'); index >= 0 {
			token = rest[:index]
			subpath = rest[index:]
			if subpath == "" {
				subpath = "/"
			}
		}
		if token == "" {
			return TriggerResult{InvalidPath: true}
		}
		token = normalizeToken(token)
		if decoded, err := url.PathUnescape(subpath); err == nil {
			subpath = decoded
		}
		payload, ok := store.LookupToken(token)
		if !ok || payload.EdgeID != edgeID || payload.RuleID != binding.ID {
			return TriggerResult{InvalidPath: true}
		}
		return TriggerResult{Token: token, Payload: payload, Source: "path", Subpath: subpath}
	}
	if !hasSource(binding.Router.Trigger.Sources, "header") {
		return TriggerResult{}
	}
	for _, ht := range headerTriggersOf(binding.Router.Trigger) {
		for _, value := range request.Header.Values(ht.Name) {
			for _, candidate := range ExtractCandidates(value, ht.Extract, ht.Pattern) {
				candidate = normalizeToken(candidate)
				payload, ok := store.LookupToken(candidate)
				if !ok || payload.EdgeID != edgeID || payload.RuleID != binding.ID {
					continue
				}
				return TriggerResult{Token: candidate, Payload: payload, Source: "header", Subpath: request.URL.Path, HeaderName: ht.Name}
			}
		}
	}
	return TriggerResult{}
}

func normalizeToken(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		return decoded
	}
	return value
}

func hasSource(sources []string, wanted string) bool {
	for _, source := range sources {
		if source == wanted {
			return true
		}
	}
	return false
}

// headerTriggersOf returns per-header rules when configured, otherwise the
// global headerNames/headerExtract shorthand as a synthetic list.
func headerTriggersOf(trigger Trigger) []HeaderTrigger {
	if len(trigger.HeaderTriggers) > 0 {
		return trigger.HeaderTriggers
	}
	out := make([]HeaderTrigger, 0, len(trigger.HeaderNames))
	for _, name := range trigger.HeaderNames {
		out = append(out, HeaderTrigger{Name: name, Extract: trigger.HeaderExtract, Pattern: trigger.HeaderPattern})
	}
	return out
}

// MethodAllowed reports whether the decoy router accepts the request method.
func MethodAllowed(binding Binding, method string) bool {
	if len(binding.Router.Methods) == 0 {
		return true
	}
	for _, allowed := range binding.Router.Methods {
		if strings.EqualFold(allowed, method) {
			return true
		}
	}
	return false
}
