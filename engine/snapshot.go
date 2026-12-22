package engine

import "net/http"

// ObserveExchange evaluates detached, bounded copies. Never pass live streams.
// Both phases share the same request context so dual rules can be evaluated.
func (e *Engine) ObserveExchange(r *http.Request, response *http.Response) error {
	rc := &RequestContext{Host: r.Host, ExpectResponseHook: response != nil, ProtectionMode: "observe"}
	r = r.WithContext(AttachRequestContext(r.Context(), rc))
	defer e.FlushPendingEvidence(rc)
	e.serve(&observationWriter{header: make(http.Header)}, r, true)
	if response != nil {
		response.Request = r
		return e.InspectResponse(response, true)
	}
	return nil
}
