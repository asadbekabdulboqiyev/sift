package shared

import "testing"

func TestLogSafe(t *testing.T) {
	cases := map[string]string{
		"plain text":        "plain text",
		"tab\tkept":         "tab\tkept",
		"line\nbreak":       `line\x0abreak`,
		"cr\r":              `cr\x0d`,
		"esc\x1b[31mred":    `esc\x1b[31mred`,
		"nul\x00":           `nul\x00`,
		"c1\u0085next":      `c1\u0085next`,
		"del\x7f":           `del\x7f`,
		"unicode 日本語 stays": "unicode 日本語 stays",
	}
	for in, want := range cases {
		if got := LogSafe(in); got != want {
			t.Errorf("LogSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
