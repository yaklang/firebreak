package discovery

import "fmt"

// Resource preflight only: TOML semantics still come exclusively from go-toml.
// Ignore quoted/literal/multiline strings and comments when counting container
// nesting and dotted keys, before a recursive decoder allocates their trees.
func (l *loader) tomlBudget(data []byte) error {
	depth, dots := 0, 0
	quote := byte(0)
	triple := false
	beforeValue := true
	for i := 0; i < len(data); i++ {
		if i%4096 == 0 {
			if err := l.ctx.Err(); err != nil {
				return err
			}
		}
		c := data[i]
		if quote != 0 {
			if quote == '"' && c == '\\' {
				i++
				continue
			}
			if c == quote {
				if !triple {
					quote = 0
				} else if i+2 < len(data) && data[i+1] == quote && data[i+2] == quote {
					i += 2
					quote = 0
				}
			}
			continue
		}
		if c == '#' {
			for i < len(data) && data[i] != '\n' {
				i++
			}
			dots = 0
			beforeValue = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			triple = i+2 < len(data) && data[i+1] == c && data[i+2] == c
			if triple {
				i += 2
			}
			continue
		}
		switch c {
		case '[', '{':
			depth++
			if depth > l.options.MaxDepth {
				return fmt.Errorf("TOML container depth limit exceeded")
			}
		case ']', '}':
			depth--
		case '=':
			beforeValue = false
		case '.':
			if beforeValue {
				dots++
				if dots >= l.options.MaxDepth {
					return fmt.Errorf("TOML dotted key depth limit exceeded")
				}
			}
		case '\n':
			dots = 0
			beforeValue = true
		}
	}
	return nil
}
func boundedTOMLTree(v any, depth, limit int) bool {
	if depth > limit {
		return false
	}
	switch n := v.(type) {
	case map[string]any:
		for _, child := range n {
			if !boundedTOMLTree(child, depth+1, limit) {
				return false
			}
		}
	case []any:
		for _, child := range n {
			if !boundedTOMLTree(child, depth+1, limit) {
				return false
			}
		}
	}
	return true
}
