// Package shared - display and log safety helpers.
package shared

import (
	"fmt"
	"strings"
)

// LogSafe escapes control characters in untrusted text before it is printed
// or logged. A crawled URL, an HTTP header or a library error can carry
// newlines and terminal escapes: unescaped, they forge log lines and can drive
// the terminal. Clean text is returned unchanged, so existing output stays
// byte-identical.
func LogSafe(s string) string {
	needs := false
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte('\t')
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
