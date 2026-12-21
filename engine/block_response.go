package engine

import (
	"net/http"
	"strings"
	"sync"

	"github.com/yaklang/firebreak/blockpage"
	"github.com/yaklang/firebreak/firetpl"
)

// Previously deployed built-ins include their own generic text. Recognize only
// the shipped body for that rule, leaving administrator-authored responses intact.
var builtinBlockBodies = sync.OnceValue(func() map[string]string {
	rules, _ := firetpl.LoadBuiltinRules()
	bodies := make(map[string]string, len(rules))
	for _, rule := range rules {
		bodies[rule.ID] = rule.Template.Mitigation.ResponseBody
	}
	return bodies
})

func defaultBlockResponse(id string, tpl *firetpl.Template) bool {
	m := tpl.Mitigation
	for key := range m.ResponseHeaders {
		if strings.HasPrefix(strings.ToLower(key), "content-") {
			return false
		}
	}
	return m.ResponseBody == "" || (id == tpl.ID && m.ResponseBody == builtinBlockBodies()[id])
}

// writeGRPCBlock writes an HTTP/2-compatible gRPC status denial instead of HTML/text
// error bodies so gRPC clients surface crisp PermissionDenied / ResourceExhausted errors.
func writeGRPCBlock(w http.ResponseWriter, r *http.Request, code int) bool {
	if !firetpl.IsNativeGRPCRequest(r) {
		return false
	}
	status, message := grpcDenialStatus(code)
	setGRPCDenialHeaders(w.Header(), status, message)
	w.WriteHeader(http.StatusOK)
	return true
}

func grpcDenialStatus(code int) (string, string) {
	switch code {
	case http.StatusBadRequest, http.StatusUnsupportedMediaType:
		return "3", "invalid request"
	case http.StatusTooManyRequests:
		return "8", "rate limit exceeded"
	case http.StatusServiceUnavailable:
		return "14", "service overloaded"
	case http.StatusRequestEntityTooLarge:
		return "8", "request payload exceeds limit"
	default:
		return "7", "request blocked by FireBreak Edge"
	}
}

func setGRPCDenialHeaders(header http.Header, status, message string) {
	header.Set("Content-Type", "application/grpc")
	header.Set("Grpc-Status", status)
	header.Set("Grpc-Message", message)
	header.Set("Cache-Control", "no-store")
}

func writeInputError(w http.ResponseWriter, r *http.Request, code int) {
	if writeGRPCBlock(w, r, code) {
		return
	}
	if code == http.StatusRequestEntityTooLarge && blockpage.Write(w, r, code) {
		return
	}
	http.Error(w, http.StatusText(code), code)
}
