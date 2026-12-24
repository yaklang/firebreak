package honeypot

import (
	"encoding/json"
	"io/fs"
)

// ArchiveFromFS packages a fixed directory with the same ordering, timestamps
// and archive layout as the built-in catalogue.
func ArchiveFromFS(fsys fs.FS, root string) ([]byte, error) {
	return buildArchiveFromFS(fsys, root)
}

// Route exposes the matched channel and token-free route to local observers.
// Neither the raw header value nor the signed path is returned.
func (m *Match) Route() (source, path string) {
	if m == nil || m.invalid {
		return "", ""
	}
	return m.source, redactToken(m.subpath, m.token)
}

// RedactedContent removes this interaction's live token from a static preview.
func (m *Match) RedactedContent(value string) string {
	if m == nil || m.token == "" {
		return ""
	}
	return redactToken(value, m.token)
}

// WithLocalEntry creates an independent, validated runtime variant. The
// archive and its content hash are never modified, nor is a changed mechanism
// loaded under an existing hash. This only applies to local HTTP deployments.
func (p *Package) WithLocalEntry(entry Entry) (*Package, error) {
	copy := *p
	copy.Meta.Entry = entry
	if issues := copy.Meta.Validate(); len(issues) > 0 {
		return nil, issues[0]
	}
	raw, err := json.Marshal(copy.Meta)
	if err != nil {
		return nil, err
	}
	copy.MetaJSON = raw
	copy.Hash, copy.Size = packageHash(&copy)
	return &copy, nil
}
