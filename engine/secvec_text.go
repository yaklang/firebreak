package engine

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strings"

	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

// Reconstruct only the application value, independently of heuristic
// candidate decoding. No assembled, nested, truncated or multiply
// decoded value can authorize a change in enforcement.
func localTextEvidence(r *http.Request, body []byte, h secvec.ParamHit, fields []p.SecVecTextField) bool {
	if r == nil || r.URL == nil || len(h.Value) > 256 || len(body) > 2048 || len(r.URL.RawQuery) > 1024 ||
		h.Location != secvec.LocQuery && h.Location != secvec.LocBody || !p.IsTextFieldName(h.Name) || isSuspiciousDissectorKey(h.Name) ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || r.ContentLength != int64(len(body)) {
		return false
	}
	kind := secvec.ClassifyTextFragment([]byte(h.Value))
	switch kind {
	case secvec.TextSQLCaption:
		if h.Verdict.Label != secvec.ClassSQLi {
			return false
		}
	case secvec.TextFormulaCaption:
		if h.Verdict.Label != secvec.ClassSQLi && h.Verdict.Label != secvec.ClassCMDi {
			return false
		}
	case secvec.TextMarkupCaption, secvec.TextScriptExample:
		if h.Verdict.Label != secvec.ClassXSS {
			return false
		}
	default:
		return false
	}
	source := "query"
	if h.Location == secvec.LocQuery {
		if r.Method != "GET" || len(body) != 0 || strings.ContainsAny(r.URL.RawQuery, "&;") {
			return false
		}
		key, value, ok := strings.Cut(r.URL.RawQuery, "=")
		v, err := url.QueryUnescape(value)
		if !ok || err != nil || key != h.Name || v != h.Value {
			return false
		}
	} else {
		source = "json"
		if r.Method != "POST" && r.Method != "PUT" && r.Method != "PATCH" || r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 {
			return false
		}
		typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") ||
			!singleJSONText(body, h.Name, h.Value) {
			return false
		}
	}
	if kind != secvec.TextScriptExample {
		return true
	}
	for _, f := range fields {
		if f.Name == h.Name && f.Source == source && r.Method == f.Method && p.CanonicalHost(r.Host) == f.Host && r.URL.EscapedPath() == f.Path {
			return true
		}
	}
	return false
}

func singleJSONText(body []byte, name, value string) bool {
	if !json.Valid(body) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return false
	}
	k, err := d.Token()
	if err != nil || k != name {
		return false
	}
	v, err := d.Token()
	return err == nil && v == value && !d.More()
}
