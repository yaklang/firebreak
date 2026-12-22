package discovery

import (
	"errors"
	"strconv"
	"strings"
)

// HAProxy has shell-like weak/strong quoting, quote concatenation, backslash
// escapes and inline comments. Apache's tokenizer has different semantics.
// Variable expansion is left unresolved, never taken from Edge's environment.
func haproxyWords(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	quote := byte(0)
	active := false
	flush := func() {
		if active {
			words = append(words, word.String())
			word.Reset()
			active = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if c == '\\' {
			if i+1 >= len(line) {
				return nil, errors.New("unfinished HAProxy escape")
			}
			i++
			c = line[i]
			if c == 'n' {
				c = '\n'
			} else if c == 'r' {
				c = '\r'
			} else if c == 't' {
				c = '\t'
			} else if c == 'x' {
				if i+2 >= len(line) {
					return nil, errors.New("incomplete HAProxy hex escape")
				}
				v, err := strconv.ParseUint(line[i+1:i+3], 16, 8)
				if err != nil {
					return nil, errors.New("invalid HAProxy hex escape")
				}
				c = byte(v)
				i += 2
			}
			word.WriteByte(c)
			active = true
			continue
		}
		if quote == '"' {
			if c == '"' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		switch c {
		case '#':
			flush()
			return words, nil
		case '\'', '"':
			quote = c
			active = true
		case ' ', '\t', '\r':
			flush()
		default:
			word.WriteByte(c)
			active = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed HAProxy quote")
	}
	flush()
	return words, nil
}
