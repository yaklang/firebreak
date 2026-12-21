package discovery

import (
	"fmt"
	"strconv"
	"strings"
)

// This parser is for offline candidate files only. The live collector obtains
// effective arguments/specifiers/drop-ins from systemd over typed D-Bus.
func systemdWords(input string) ([]string, error) {
	var words []string
	for i := 0; i < len(input); {
		if input[i] == ' ' || input[i] == '\t' {
			i++
			continue
		}
		if len(words) >= 4096 {
			return nil, fmt.Errorf("systemd argument limit exceeded")
		}
		quote := byte(0)
		if input[i] == '\'' || input[i] == '"' {
			quote = input[i]
			i++
		}
		var word strings.Builder
		closed := quote == 0
		for i < len(input) {
			c := input[i]
			if quote != 0 && c == quote {
				i++
				closed = true
				break
			}
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			if c == '\\' {
				if i+1 < len(input) && input[i+1] == 's' {
					word.WriteByte(' ')
					i += 2
					continue
				}
				// Go's character unquoter has the same fixed-width C escapes, except
				// systemd also permits both escaped quote styles and the \s escape.
				if i+1 < len(input) && (input[i+1] == '\'' || input[i+1] == '"') {
					word.WriteByte(input[i+1])
					i += 2
					continue
				}
				r, multi, tail, err := strconv.UnquoteChar(input[i:], '"')
				if err != nil || r == 0 {
					return nil, fmt.Errorf("invalid systemd escape")
				}
				i = len(input) - len(tail)
				if multi {
					word.WriteRune(r)
				} else {
					word.WriteByte(byte(r))
				}
				continue
			}
			if c == 0 || c == '\r' || c == '\n' {
				return nil, fmt.Errorf("invalid systemd argument")
			}
			word.WriteByte(c)
			i++
		}
		if !closed {
			return nil, fmt.Errorf("unterminated systemd quote")
		}
		if i < len(input) && input[i] != ' ' && input[i] != '\t' {
			return nil, fmt.Errorf("missing separator after systemd quote")
		}
		words = append(words, word.String())
	}
	return words, nil
}
func parseSystemdUnitFile(l *loader, data []byte, source Source) Service {
	s := Service{Manager: "systemd-file", State: "configured", Source: source, ConfigurationState: "candidate"}
	section := ""
	var continuation strings.Builder
	var commands [][]string
	for index, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			continuation.WriteString(strings.TrimSuffix(line, "\\"))
			continuation.WriteByte(' ')
			continue
		}
		if continuation.Len() > 0 {
			continuation.WriteString(line)
			line = continuation.String()
			continuation.Reset()
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "Service" {
			continue
		}
		key, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, v = strings.TrimSpace(key), strings.TrimSpace(v)
		if key != "ExecStart" && key != "WorkingDirectory" && key != "RootDirectory" {
			continue
		}
		if key == "ExecStart" && v == "" {
			commands = nil
			continue
		}
		args, err := systemdWords(v)
		if err != nil {
			l.issue("unit_syntax", "warning", err.Error(), Source{source.File, index + 1})
			continue
		}
		switch key {
		case "ExecStart":
			if len(args) > 0 {
				commands = append(commands, args)
			}
		case "WorkingDirectory":
			if len(args) == 1 {
				s.WorkingDirectory = args[0]
			}
		case "RootDirectory":
			if len(args) == 1 {
				s.RootDirectory = args[0]
			}
		}
	}
	if continuation.Len() > 0 {
		l.issue("unit_syntax", "warning", "Unfinished unit continuation.", source)
	}
	if len(commands) == 1 {
		s.Args = commands[0]
		s.Executable = strings.TrimLeft(s.Args[0], "-+!:@")
		s.Engine = serverEngine(Process{Executable: s.Executable, Args: s.Args})
		s.ConfigPath, s.ConfigPrefix = serviceConfig(s)
	} else if len(commands) > 1 {
		s.ConfigurationState = "multiple_commands"
		l.issue("unit_multiple_commands", "warning", "Multiple ExecStart commands cannot identify one effective server configuration.", source)
	}
	return s
}
