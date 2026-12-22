package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"

	"gopkg.in/yaml.v3"
)

// JSON is not parsed as YAML: JSON's quoting, separators and trailing-token
// rules must be enforced. Syntax nodes share the extraction layer, but the
// decoder is encoding/json and duplicate keys are explicitly rejected.
func jsonData(l *loader, data []byte, source Source) *yaml.Node {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var newlines []int
	for i, b := range data {
		if b == '\n' {
			newlines = append(newlines, i)
		}
	}
	line := func() int { return 1 + sort.SearchInts(newlines, int(d.InputOffset())) }
	var read func(int) (*yaml.Node, error)
	read = func(depth int) (*yaml.Node, error) {
		if depth > l.options.MaxDepth {
			return nil, errors.New("JSON nesting limit exceeded")
		}
		if err := l.ctx.Err(); err != nil {
			return nil, err
		}
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		n := &yaml.Node{Kind: yaml.ScalarNode, Line: line()}
		switch v := t.(type) {
		case json.Delim:
			switch v {
			case '{':
				n.Kind = yaml.MappingNode
				keys := map[string]bool{}
				for d.More() {
					k, err := d.Token()
					if err != nil {
						return nil, err
					}
					key, ok := k.(string)
					if !ok || keys[key] {
						return nil, errors.New("duplicate or non-string JSON key")
					}
					keys[key] = true
					keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key, Line: line()}
					value, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					n.Content = append(n.Content, keyNode, value)
				}
				if end, err := d.Token(); err != nil || end != json.Delim('}') {
					return nil, errors.New("unclosed JSON object")
				}
			case '[':
				n.Kind = yaml.SequenceNode
				for d.More() {
					value, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					n.Content = append(n.Content, value)
				}
				if end, err := d.Token(); err != nil || end != json.Delim(']') {
					return nil, errors.New("unclosed JSON array")
				}
			default:
				return nil, errors.New("unexpected JSON delimiter")
			}
		case string:
			n.Value = v
			n.Tag = "!!str"
		case json.Number:
			n.Value = string(v)
			n.Tag = "!!float"
		case bool:
			n.Value = strconv.FormatBool(v)
			n.Tag = "!!bool"
		case nil:
			n.Tag = "!!null"
		default:
			return nil, errors.New("unsupported JSON token")
		}
		return n, nil
	}
	root, err := read(0)
	if err != nil {
		l.issue("config_syntax", "error", "Invalid JSON, duplicate key or nesting limit exceeded.", source)
		return nil
	}
	if _, err := d.Token(); err != io.EOF {
		l.issue("config_syntax", "error", "Unexpected content after JSON document.", source)
		return nil
	}
	if root.Kind != yaml.MappingNode {
		l.issue("config_structure", "error", "Expected a JSON configuration object.", source)
		return nil
	}
	return root
}
