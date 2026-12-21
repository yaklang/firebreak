package discovery

import (
	"fmt"
	"strings"
	"unicode"
)

// Caddy uses newline-delimited directives, standalone braces, quoted/raw
// strings, continued lines and heredocs. Only a double quote is unescaped
// inside a quoted string; a path such as C:\site must retain its backslash.
func caddyTokens(data string) ([]token, error) {
	input := []rune(strings.TrimPrefix(data, "\ufeff"))
	var tokens []token
	line := 1
	for i := 0; i < len(input); {
		if len(tokens) >= 200000 {
			return nil, fmt.Errorf("Caddy token limit (200000) exceeded")
		}
		c := input[i]
		if unicode.IsSpace(c) {
			if c == '\n' {
				tokens = append(tokens, token{value: "\n", line: line, control: true})
				line++
			}
			i++
			continue
		}
		if c == '#' {
			for i < len(input) && input[i] != '\n' {
				i++
			}
			continue
		}
		start := line
		if c == '"' || c == 96 {
			quote := c
			i++
			var b strings.Builder
			closed := false
			for i < len(input) {
				c = input[i]
				i++
				if c == quote {
					closed = true
					break
				}
				if c == '\\' && quote == '"' && i < len(input) {
					next := input[i]
					i++
					if next != '"' {
						b.WriteRune('\\')
					}
					c = next
				}
				if c == '\n' {
					line++
				}
				b.WriteRune(c)
			}
			if !closed {
				return nil, fmt.Errorf("unclosed Caddy quote at line %d", start)
			}
			tokens = append(tokens, token{value: b.String(), line: start})
			continue
		}
		var b strings.Builder
		escapedHeredoc := false
		continued := false
		for i < len(input) && !unicode.IsSpace(input[i]) {
			c = input[i]
			i++
			if c == '\\' && i < len(input) {
				if input[i] == '\r' && i+1 < len(input) && input[i+1] == '\n' {
					i++
				}
				if input[i] == '\n' {
					i++
					line++
					continued = true
					break
				}
				if input[i] == '<' {
					escapedHeredoc = true
				} else {
					b.WriteRune(c)
				}
				b.WriteRune(input[i])
				i++
				continue
			}
			b.WriteRune(c)
		}
		word := b.String()
		if word == "" && continued {
			continue
		}
		newline := i < len(input) && (input[i] == '\n' || input[i] == '\r' && i+1 < len(input) && input[i+1] == '\n')
		if strings.HasPrefix(word, "<<") && !escapedHeredoc && newline {
			marker := strings.TrimPrefix(word, "<<")
			if marker == "" {
				return nil, fmt.Errorf("empty Caddy heredoc marker at line %d", start)
			}
			for _, r := range marker {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
					return nil, fmt.Errorf("invalid Caddy heredoc marker at line %d", start)
				}
			}
			if input[i] == '\r' {
				i++
			}
			i++
			line++
			var body []string
			closed := false
			for i < len(input) {
				begin := i
				for i < len(input) && input[i] != '\n' {
					i++
				}
				row := strings.TrimSuffix(string(input[begin:i]), "\r")
				trimmed := strings.TrimLeft(row, " \t")
				if strings.HasPrefix(trimmed, marker) {
					padding := row[:len(row)-len(trimmed)]
					for j, text := range body {
						if text == "" {
							continue
						}
						if !strings.HasPrefix(text, padding) {
							return nil, fmt.Errorf("inconsistent Caddy heredoc indentation at line %d", start+j+1)
						}
						body[j] = strings.TrimPrefix(text, padding)
					}
					word = strings.Join(body, "\n")
					i = begin + len([]rune(padding+marker))
					closed = true
					break
				}
				body = append(body, row)
				if i < len(input) {
					i++
					line++
				}
			}
			if !closed {
				return nil, fmt.Errorf("unclosed Caddy heredoc at line %d", start)
			}
			tokens = append(tokens, token{value: word, line: start})
			continue
		}
		tokens = append(tokens, token{value: word, line: start, control: word == "{" || word == "}"})
	}
	return tokens, nil
}
