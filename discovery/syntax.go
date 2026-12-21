package discovery

import (
	"fmt"
	"strings"
)

type directive struct {
	name       string
	args       []string
	children   []directive
	source     Source
	tokenIndex int
	start, end int
}

type token struct {
	value      string
	line       int
	control    bool
	start, end int
}

// nginxTokens implements Nginx's argument grammar, not shell splitting.
// A quote opens only at a token boundary; a closing quote requires a separator.
// A hash inside a word and a closing brace inside an unquoted word are literal.
func nginxTokens(data string) ([]token, error) {
	var result []token
	var word strings.Builder
	line, start := 1, 1
	wordStart, wordEnd := 0, 0
	quote := byte(0)
	active, afterQuote, dollar := false, false, false
	flush := func() {
		if active {
			result = append(result, token{value: word.String(), line: start, start: wordStart, end: wordEnd})
			word.Reset()
			active = false
			dollar = false
		}
	}
	for i := 0; i < len(data); i++ {
		if len(result) >= 200000 {
			return nil, fmt.Errorf("Nginx token limit (200000) exceeded")
		}
		c := data[i]
		wordEnd = i
		whitespace := c == ' ' || c == '\t' || c == '\r' || c == '\n'
		if c == '\n' {
			line++
		}
		if afterQuote {
			if whitespace {
				afterQuote = false
				continue
			}
			if c != ';' && c != '{' && c != ')' {
				return nil, fmt.Errorf("missing separator after quote at line %d", line)
			}
			afterQuote = false
		}
		if c == '\\' {
			if !active {
				active = true
				start = line
				wordStart = i
			}
			if i+1 == len(data) {
				return nil, fmt.Errorf("unfinished escape at line %d", line)
			}
			i++
			next := data[i]
			switch next {
			case 'n':
				word.WriteByte('\n')
			case 'r':
				word.WriteByte('\r')
			case 't':
				word.WriteByte('\t')
			case '\\', '"', '\'':
				word.WriteByte(next)
			default:
				word.WriteByte('\\')
				word.WriteByte(next)
			}
			if next == '\n' {
				line++
			}
			dollar = false
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
				wordEnd = i + 1
				flush()
				afterQuote = true
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if whitespace {
			flush()
			continue
		}
		if !active {
			if c == '#' {
				for i+1 < len(data) && data[i+1] != '\n' {
					i++
				}
				continue
			}
			if c == ';' || c == '{' || c == '}' {
				result = append(result, token{value: string(c), line: line, control: true, start: i, end: i + 1})
				continue
			}
			start = line
			wordStart = i
			active = true
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
		} else if c == ';' || c == '{' && !dollar {
			flush()
			result = append(result, token{value: string(c), line: line, control: true, start: i, end: i + 1})
			continue
		}
		word.WriteByte(c)
		if c != '{' {
			dollar = c == '$'
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote at line %d", start)
	}
	wordEnd = len(data)
	flush()
	return result, nil
}

func parseNginx(data, file string, maxDepth int) ([]directive, error) {
	tokens, err := nginxTokens(strings.TrimPrefix(data, "\ufeff"))
	if err != nil {
		return nil, err
	}
	index := 0
	var block func(int, bool) ([]directive, error)
	block = func(depth int, nested bool) ([]directive, error) {
		if depth > maxDepth {
			return nil, fmt.Errorf("configuration nesting limit exceeded")
		}
		var nodes []directive
		for index < len(tokens) {
			t := tokens[index]
			index++
			if t.control {
				if t.value == "}" && nested {
					return nodes, nil
				}
				return nil, fmt.Errorf("unexpected %s at line %d", t.value, t.line)
			}
			n := directive{name: t.value, source: Source{file, t.line}, tokenIndex: index - 1, start: t.start}
			terminated := false
			for index < len(tokens) {
				t = tokens[index]
				index++
				if !t.control {
					n.args = append(n.args, t.value)
					continue
				}
				if t.value == ";" {
					terminated = true
					break
				}
				if t.value == "{" {
					n.children, err = block(depth+1, true)
					if err != nil {
						return nil, err
					}
					terminated = true
					break
				}
				return nil, fmt.Errorf("missing semicolon before line %d", t.line)
			}
			if !terminated {
				return nil, fmt.Errorf("unterminated directive at line %d", n.source.Line)
			}
			n.end = tokens[index-1].end
			nodes = append(nodes, n)
		}
		if nested {
			return nil, fmt.Errorf("unclosed block")
		}
		return nodes, nil
	}
	return block(0, false)
}

// Apache preserves backslashes outside quotes (including Windows paths),
// strips comments only at the beginning of a logical line, and joins lines.
func apacheWords(line string) ([]string, error) {
	var result []string
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		var word strings.Builder
		quote := byte(0)
		if line[i] == '"' || line[i] == '\'' {
			quote = line[i]
			i++
		}
		closed := quote == 0
		for i < len(line) {
			c := line[i]
			if quote != 0 && c == quote {
				i++
				closed = true
				break
			}
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			if quote != 0 && c == '\\' && i+1 < len(line) && (line[i+1] == quote || line[i+1] == '\\') {
				i++
				c = line[i]
			}
			word.WriteByte(c)
			i++
		}
		if !closed {
			return nil, fmt.Errorf("unterminated quoted argument")
		}
		result = append(result, word.String())
	}
	return result, nil
}

func parseApache(data, file string, maxDepth int) ([]directive, error) {
	root := directive{}
	stack := []*directive{&root}
	var logical strings.Builder
	start := 1
	lines := strings.Split(strings.TrimPrefix(data, "\ufeff"), "\n")
	for index, raw := range lines {
		raw = strings.TrimSuffix(raw, "\r")
		if logical.Len() == 0 {
			start = index + 1
		}
		if strings.HasSuffix(raw, "\\") {
			logical.WriteString(strings.TrimSuffix(raw, "\\"))
			continue
		}
		logical.WriteString(raw)
		line := strings.TrimSpace(logical.String())
		logical.Reset()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		section := strings.HasPrefix(line, "<")
		closing := strings.HasPrefix(line, "</")
		if section {
			if !strings.HasSuffix(line, ">") {
				return nil, fmt.Errorf("unterminated section at line %d", start)
			}
			line = strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
		}
		words, err := apacheWords(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", start, err)
		}
		if len(words) == 0 {
			return nil, fmt.Errorf("empty section at line %d", start)
		}
		name := strings.ToLower(words[0])
		if closing {
			if len(stack) == 1 || strings.TrimPrefix(name, "/") != stack[len(stack)-1].name || len(words) != 1 {
				return nil, fmt.Errorf("mismatched section at line %d", start)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		parent := stack[len(stack)-1]
		parent.children = append(parent.children, directive{name: name, args: words[1:], source: Source{file, start}})
		if section {
			if len(stack) > maxDepth {
				return nil, fmt.Errorf("configuration nesting limit exceeded")
			}
			stack = append(stack, &parent.children[len(parent.children)-1])
		}
	}
	if logical.Len() > 0 {
		return nil, fmt.Errorf("unfinished line continuation")
	}
	if len(stack) != 1 {
		return nil, fmt.Errorf("unclosed section %s", stack[len(stack)-1].name)
	}
	return root.children, nil
}

// NginxDirective exposes byte spans so deployment edits preserve unrelated text.
// Parsing uses the same bounded grammar as inventory, including quoted braces.
type NginxDirective struct {
	Name             string
	Args             []string
	Children         []NginxDirective
	Start, End, Line int
}

func ParseNginxDocument(data string) ([]NginxDirective, error) {
	offset := 0
	if strings.HasPrefix(data, "\ufeff") {
		offset = 3
	}
	nodes, err := parseNginx(data, "", 64)
	if err != nil {
		return nil, err
	}
	var convert func([]directive) []NginxDirective
	convert = func(nodes []directive) []NginxDirective {
		out := make([]NginxDirective, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, NginxDirective{Name: n.name, Args: n.args, Children: convert(n.children), Start: n.start + offset, End: n.end + offset, Line: n.source.Line})
		}
		return out
	}
	return convert(nodes), nil
}
