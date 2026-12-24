package honeypot

import "embed"

// Keep CE's HTTP allowlist separate from the full registry. Adding a package
// in Core must not implicitly authorize its code or assets in a local console.
//
//go:embed all:builtin/agent-api-lure all:builtin/credential-leak-lure
var httpBuiltinFS embed.FS

// HTTPBuiltinArchive uses the exact same ZIP format and bytes as Core.
func HTTPBuiltinArchive(id string) ([]byte, error) {
	return buildArchiveFromFS(httpBuiltinFS, "builtin/"+id)
}
