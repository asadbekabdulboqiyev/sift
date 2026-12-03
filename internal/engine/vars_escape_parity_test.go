package engine

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// referenceJSONMarshalContent is the implementation renderBody used before the
// hand-written escaper: marshal the value and strip the surrounding quotes.
func referenceJSONMarshalContent(t *testing.T, s string) string {
	t.Helper()
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q) failed: %v", s, err)
	}
	if len(encoded) < 2 {
		t.Fatalf("json.Marshal(%q) returned %q, too short", s, encoded)
	}
	return string(encoded[1 : len(encoded)-1])
}

// TestRenderBodyEscapingMatchesJSONMarshal pins the escaping rule to
// encoding/json. renderBody substitutes a value inside a JSON string literal,
// so the substitution has to escape exactly what json.Marshal escapes and
// nothing else; a divergence here silently corrupts request bodies.
func TestRenderBodyEscapingMatchesJSONMarshal(t *testing.T) {
	values := []string{
		"",
		"plain",
		`say "hi"`,
		`back\slash`,
		`both "and" \ here`,
		"tab\there",
		"line\nbreak",
		"carriage\rreturn",
		"null\x00byte",
		"bell\x07",
		"form\x0cfeed",
		"escape\x1b",
		"unit\x1fsep",
		"del\x7f",
		"<script>alert(1)</script>",
		"a & b",
		"it's",
		"naïve café",
		"日本語テキスト",
		"emoji 😀🎉",
		"line\u2028sep",
		"para\u2029sep",
		"\u2028",
		"\u2029",
		// Invalid UTF-8: a lone continuation byte, a truncated sequence, and
		// a truncated 3-byte sequence.
		"bad\x80byte",
		"trunc\xe2\x82",
		"trunc3\xe2\x82x",
		"mixed\xffvalid",
		strings.Repeat(`"`, 40),
		strings.Repeat("\x00", 40),
		strings.Repeat("é", 40),
		"user42@test.local",
		"https://example.test/a?b=c&d=e",
		"100% <safe>",
	}
	for b := 0; b < 256; b++ {
		values = append(values, string([]byte{byte(b)}))
		values = append(values, "a"+string([]byte{byte(b)})+"z")
	}
	for _, v := range values {
		want := referenceJSONMarshalContent(t, v)
		var b strings.Builder
		writeJSONStringContent(&b, v)
		if got := b.String(); got != want {
			t.Fatalf("writeJSONStringContent(%q) = %q, json.Marshal content = %q", v, got, want)
		}
	}
}

// TestRenderBodyEscapingEndToEnd checks the escaper where it is actually used:
// inside a template whose placeholder sits between double quotes. The output
// must contain the same bytes the old json.Marshal path produced.
func TestRenderBodyEscapingEndToEnd(t *testing.T) {
	vars := map[string]string{
		"v":   `a "quoted" \ value <&>` + "\n" + "\x00" + "é😀",
		"raw": "1",
	}
	tmpl := `{"v":"{{v}}","raw":{{raw}}}`
	want := `{"v":"` + referenceJSONMarshalContent(t, vars["v"]) + `","raw":1}`
	if got := renderBody(tmpl, vars); got != want {
		t.Fatalf("renderBody = %q, want %q", got, want)
	}
	// The escaped output must still be valid JSON with the original value.
	var decoded struct {
		V   string `json:"v"`
		Raw int    `json:"raw"`
	}
	if err := json.Unmarshal([]byte(renderBody(tmpl, vars)), &decoded); err != nil {
		t.Fatalf("rendered body is not valid JSON: %v", err)
	}
	if decoded.V != vars["v"] || decoded.Raw != 1 {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}

// TestNewVarsWideIndices covers the scratch-buffer growth path in newVars. The
// derived values for a large user index no longer fit the inline buffer, so the
// append has to grow it; the substrings must still come out intact.
func TestNewVarsWideIndices(t *testing.T) {
	sc := &config.Scenario{Variables: map[string]string{"env": "staging"}}
	indices := []int{
		0, 1, 9, 10, 99, 100, 999, 1000,
		123456789,
		math.MaxInt32,
	}
	for _, idx := range indices {
		vars := newVars(sc, idx)
		n := strconv.Itoa(idx + 1)
		want := map[string]string{
			"user":  "user" + n,
			"pass":  "pass" + n,
			"email": "user" + n + "@test.local",
			"item":  "item" + n,
			"id":    n,
		}
		for k, w := range want {
			if vars[k] != w {
				t.Fatalf("index %d: %s = %q, want %q", idx, k, vars[k], w)
			}
		}
		putVars(vars)
	}
}
