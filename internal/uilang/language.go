// Package uilang selects the language of human-facing output. Policy, stored
// evidence, API identifiers and sources never depend on this preference.
package uilang

import (
	"os"
	"strings"

	"golang.org/x/text/language"
)

type Language string

const (
	Chinese Language = "zh-CN"
	English Language = "en"
)

func (l Language) Text(zh, en string) string {
	if l == English {
		return en
	}
	return zh
}

// Process is used by the CLI and unattended patrols. A browser preference
// must not modify the service language for other operators.
func Process() Language {
	for _, key := range []string{"FIREBREAK_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		primary, _, _ := strings.Cut(v, ".")
		primary, _, _ = strings.Cut(primary, "_")
		primary, _, _ = strings.Cut(primary, "-")
		switch primary {
		case "zh":
			return Chinese
		case "en", "c", "posix":
			return English
		}
	}
	return Chinese
}

// Request handles a standard Accept-Language value for one interactive job.
// Only a supported language is passed on, never the original header.
func Request(header string) Language {
	switch header {
	case "", "zh", "zh-CN":
		return Chinese
	case "en", "en-US", "en-GB":
		return English
	}
	if len(header) <= 512 {
		tags, _, err := language.ParseAcceptLanguage(header)
		if err == nil {
			for _, t := range tags {
				base, _ := t.Base()
				if t == language.Und {
					continue
				}
				switch base.String() {
				case "en":
					return English
				case "zh":
					return Chinese
				}
			}
		}
	}
	// Legacy local clients do not send this header and expect Chinese.
	return Chinese
}
