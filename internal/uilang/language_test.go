package uilang

import (
	"strings"
	"testing"
)

func TestProcess(t *testing.T) {
	for _, v := range []string{"FIREBREAK_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		t.Setenv(v, "")
	}
	tests := []struct {
		key, value string
		want       Language
	}{
		{"LANG", "", Chinese},
		{"LANG", "en_US.UTF-8", English},
		{"LC_MESSAGES", "zh-Hans", Chinese},
		{"LC_ALL", "C.UTF-8", English},
		{"FIREBREAK_LANG", "zh-CN", Chinese},
		{"FIREBREAK_LANG", "En", English},
	}
	for _, test := range tests {
		t.Setenv(test.key, test.value)
		if got := Process(); got != test.want {
			t.Errorf("%s=%q: got %q, want %q", test.key, test.value, got, test.want)
		}
	}
}

func TestRequest(t *testing.T) {
	t.Setenv("FIREBREAK_LANG", "en")
	for input, want := range map[string]Language{
		"":                         Chinese,
		"*":                        Chinese,
		"zh-CN":                    Chinese,
		"zh-Hant-TW":               Chinese,
		"en":                       English,
		"en-GB,zh;q=0.9":           English,
		"fr,de;q=0.9,en;q=0.6":     English,
		"en;q=0,zh-Hans":           Chinese,
		"en;q=0.2,zh-CN;q=1":       Chinese,
		"xx-bad-!":                 Chinese,
		strings.Repeat("en,", 200): Chinese,
	} {
		if got := Request(input); got != want {
			t.Errorf("Request(%q) = %s, want %s", input, got, want)
		}
	}
	if Process() != English {
		t.Fatal("request preference leaked into service language")
	}
}
