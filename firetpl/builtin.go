package firetpl

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

type BuiltinRule struct {
	ID       string
	Filename string
	YAML     string
	Template *Template
}

// LoadBuiltinRules loads, parses, and validates all 30 built-in FireTpl YAML rules
// embedded in the binary, sorted deterministically by filename (01..30).
func LoadBuiltinRules() ([]BuiltinRule, error) {
	entries, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	out := make([]BuiltinRule, 0, len(names))
	for _, name := range names {
		rawBytes, err := builtinFS.ReadFile("builtin/" + name)
		if err != nil {
			return nil, fmt.Errorf("read builtin %s: %w", name, err)
		}
		yamlSrc := string(rawBytes)
		tpl, err := ParseYAML(yamlSrc)
		if err != nil {
			return nil, fmt.Errorf("parse builtin %s: %w", name, err)
		}
		out = append(out, BuiltinRule{
			ID:       tpl.ID,
			Filename: name,
			YAML:     yamlSrc,
			Template: tpl,
		})
	}
	return out, nil
}
