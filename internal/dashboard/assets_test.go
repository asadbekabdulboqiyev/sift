package dashboard

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// shellCommentLine matches a line whose first non-space character is '#'.
//
// app.js is plain browser JavaScript: a line starting with '#' is not a
// comment, it is a SyntaxError that aborts the whole file. When that happens
// nothing in the dashboard runs — no WebSocket connect (the UI sits on
// "Connecting..." forever) and no event handlers (every button is dead).
//
// This guard exists because a shell-style comment was once pasted into
// app.js next to the admin-reveal helper and shipped: the page looked wired
// but was completely inert.
var shellCommentLine = regexp.MustCompile(`(?m)^[ \t]*#`)

// TestAppJSHasNoShellComments fails if a '#' comment leaks into app.js.
func TestAppJSHasNoShellComments(t *testing.T) {
	src := string(dashboardJS)
	if loc := shellCommentLine.FindStringIndex(src); loc != nil {
		line := strings.Count(src[:loc[0]], "\n") + 1
		snippet := strings.SplitN(src[loc[0]:], "\n", 2)[0]
		t.Fatalf("app.js:%d uses a shell-style '# ' comment, which is a fatal JavaScript SyntaxError:\n\t%s\nUse // or /* */ instead.", line, strings.TrimSpace(snippet))
	}
}

// TestAppJSBalancedDelimiters catches truncation and stray fragments after an
// edit. It is not a full parser, but it understands line/block comments,
// quoted and template strings, and regex literals. The regex handling matters:
// a character class such as /[^\s"'<>]/ contains quote and bracket bytes that
// a naive scanner would read as an unterminated string, reporting a failure on
// perfectly valid JavaScript.
func TestAppJSBalancedDelimiters(t *testing.T) {
	src := string(dashboardJS)

	var braces, parens, brackets int
	inLine, inBlock, inRegex, regexClass := false, false, false, false
	var quote byte
	var escaped bool
	// lastSig is the last significant byte outside strings/comments/regex,
	// used to decide whether '/' opens a regex literal or divides.
	var lastSig byte

	// regexAllowed reports whether a '/' here starts a regex literal rather
	// than division: true after an operator, opening delimiter or block close,
	// false after an identifier, number, ')' or ']' (an expression just ended).
	regexAllowed := func() bool {
		switch lastSig {
		case 0, '(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?', '+', '-', '*', '%', '<', '>', '~', '^', '}':
			return true
		}
		return false
	}

	for i := 0; i < len(src); i++ {
		c := src[i]

		switch {
		case inLine:
			if c == '\n' {
				inLine = false
			}
			continue
		case inBlock:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		case quote != 0:
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		case inRegex:
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '[' {
				regexClass = true
				continue
			}
			if c == ']' {
				regexClass = false
				continue
			}
			if c == '/' && !regexClass {
				inRegex = false
			}
			continue
		}

		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			inLine = true
			i++
			continue
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			inBlock = true
			i++
			continue
		case c == '/' && regexAllowed():
			inRegex = true
			regexClass = false
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '{':
			braces++
		case c == '}':
			braces--
		case c == '(':
			parens++
		case c == ')':
			parens--
		case c == '[':
			brackets++
		case c == ']':
			brackets--
		}

		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			lastSig = c
		}

		if braces < 0 || parens < 0 || brackets < 0 {
			line := strings.Count(src[:i], "\n") + 1
			t.Fatalf("app.js:%d closes a delimiter that was never opened", line)
		}
	}

	if braces != 0 || parens != 0 || brackets != 0 {
		t.Fatalf("app.js has unbalanced delimiters: braces=%d parens=%d brackets=%d", braces, parens, brackets)
	}
	if inRegex {
		t.Fatal("app.js ends inside a regex literal")
	}
}

// TestDashboardAssetsAreEnglish keeps the operator UI in English. The dashboard
// is shipped as-is, so localized/non-English prose in markup or scripts would
// surface to every user.
//
// The check is script-based rather than word-based: any letter outside the
// basic Latin block is rejected unless it is an explicitly approved technical
// symbol. This is language-agnostic, so no localized words are embedded in the
// test source itself.
func TestDashboardAssetsAreEnglish(t *testing.T) {
	// Approved non-ASCII letters used by the UI (e.g. micro sign in unit labels).
	approved := map[rune]bool{
		'µ': true, // MICRO SIGN
		'μ': true, // GREEK SMALL LETTER MU
	}

	assets := map[string][]byte{
		"index.html": dashboardHTML,
		"app.js":     dashboardJS,
		"style.css":  dashboardCSS,
	}

	for name, body := range assets {
		for idx, r := range string(body) {
			if r < 128 || !unicode.IsLetter(r) || approved[r] {
				continue
			}
			line := strings.Count(string(body[:idx]), "\n") + 1
			t.Errorf("%s:%d contains non-ASCII letter %U (%c); the dashboard UI must be English only", name, line, r, r)
		}
	}
}
