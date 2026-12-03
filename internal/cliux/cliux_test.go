package cliux

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
)

func TestLevenshtein(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"a", "", 1},
		{"", "abc", 3},
		{"kitten", "sitting", 3},
		{"run", "run", 0},
		{"users", "user", 1},
		{"url", "url", 0},
		{"scan", "scn", 1},
		{"replay", "replayy", 1},
		{"abc", "xyz", 3},
	}
	for _, tt := range tests {
		if got := Levenshtein(tt.a, tt.b); got != tt.want {
			t.Errorf("Levenshtein(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestSuggestions(t *testing.T) {
	cands := []string{"run", "replay", "scan", "dashboard", "master", "worker", "pentest"}
	tests := []struct {
		input string
		want  []string
	}{
		{"ru", []string{"run"}},              // prefix
		{"scn", []string{"scan", "run"}},     // scan d=1, run d=2
		{"replayy", []string{"replay"}},      // distance 1
		{"pentestt", []string{"pentest"}},    // distance 1
		{"xyz", nil},                         // distance > 2, no prefix
		{"", nil},                            // empty input
		{"masterr", []string{"master"}},      // distance 1
		{"dashboard", []string{"dashboard"}}, // exact
	}
	for _, tt := range tests {
		got := Suggestions(tt.input, cands, 3)
		if len(got) != len(tt.want) {
			t.Errorf("Suggestions(%q) = %v, want %v", tt.input, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("Suggestions(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
			}
		}
	}
	// Max cap respected.
	if got := Suggestions("run", cands, 1); len(got) != 1 {
		t.Errorf("max cap not respected: %v", got)
	}
}

func newTestFlagSet() (*flag.FlagSet, *string, *int) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(bytes.NewBuffer(nil))
	url := fs.String("url", "", "target URL")
	users := fs.Int("users", 10, "virtual users")
	return fs, url, users
}

func TestHandleFlagErrorMissingArgument(t *testing.T) {
	fs, _, _ := newTestFlagSet()
	// Simulate: Sift run --url
	if err := fs.Parse([]string{"--url"}); err == nil {
		t.Fatal("expected parse error")
	} else {
		var buf bytes.Buffer
		code := HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err, Examples: []string{"Sift run --url https://x --users 10"}})
		if code != 2 {
			t.Errorf("exit code = %d, want 2", code)
		}
		out := buf.String()
		if !strings.Contains(out, "--url requires a value") {
			t.Errorf("missing value message not found: %q", out)
		}
		if !strings.Contains(out, "Example:") || !strings.Contains(out, "Sift run --url https://x") {
			t.Errorf("example missing: %q", out)
		}
		if !strings.Contains(out, "Sift run --help") {
			t.Errorf("help hint missing: %q", out)
		}
	}
}

func TestHandleFlagErrorUnknownFlag(t *testing.T) {
	fs, _, _ := newTestFlagSet()
	if err := fs.Parse([]string{"--userss", "5"}); err == nil {
		t.Fatal("expected parse error")
	} else {
		var buf bytes.Buffer
		HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
		out := buf.String()
		if !strings.Contains(out, "Unknown flag --userss") {
			t.Errorf("unknown flag message missing: %q", out)
		}
		if !strings.Contains(out, "Did you mean --users") {
			t.Errorf("did-you-mean missing: %q", out)
		}
	}
}

func TestHandleFlagErrorInvalidValue(t *testing.T) {
	fs, _, _ := newTestFlagSet()
	if err := fs.Parse([]string{"--users", "abc"}); err == nil {
		t.Fatal("expected parse error")
	} else {
		var buf bytes.Buffer
		HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
		out := buf.String()
		if !strings.Contains(out, `Invalid value "abc" for flag --users`) {
			t.Errorf("invalid value message missing: %q", out)
		}
		if !strings.Contains(out, "expects an integer") {
			t.Errorf("type hint missing: %q", out)
		}
	}
}

func TestSuggestionsCaseInsensitive(t *testing.T) {
	cands := []string{"url", "users", "quiet"}
	for input, want := range map[string]string{
		"URL":    "url",
		"Users":  "users",
		"QUIETT": "quiet",
		"zzz":    "",
	} {
		got := Suggestions(input, cands, 3)
		if want == "" {
			if len(got) != 0 {
				t.Errorf("Suggestions(%q) = %v, want no close match", input, got)
			}
			continue
		}
		if len(got) == 0 || got[0] != want {
			t.Errorf("Suggestions(%q) = %v, want %q first", input, got, want)
		}
	}
}

func TestHandleFlagErrorInvalidBooleanValue(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("quiet", false, "disable live progress")
	err := fs.Parse([]string{"--quiet=maybe"})
	if err == nil {
		t.Fatal("expected parse error for --quiet=maybe")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
	out := buf.String()
	if !strings.Contains(out, `Invalid value "maybe" for flag --quiet`) {
		t.Errorf("friendly boolean message missing: %q", out)
	}
	if !strings.Contains(out, "expects true or false") {
		t.Errorf("boolean type hint missing: %q", out)
	}
	if strings.Contains(out, "invalid boolean value") {
		t.Errorf("raw Go noise leaked: %q", out)
	}
}

func TestHandleFlagErrorOutOfRange(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Int("users", 10, "virtual users")
	err := fs.Parse([]string{"--users", "999999999999999999999999"})
	if err == nil {
		t.Fatal("expected range error")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
	out := buf.String()
	if !strings.Contains(out, "out of range") {
		t.Errorf("range explanation missing: %q", out)
	}
	if !strings.Contains(out, "expects an integer") {
		t.Errorf("integer hint missing: %q", out)
	}
}

func TestHandleFlagErrorNegativeUint(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Uint("port", 443, "target port")
	err := fs.Parse([]string{"--port", "-1"})
	if err == nil {
		t.Fatal("expected parse error for negative uint")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "scan", FlagSet: fs, Err: err})
	if out := buf.String(); !strings.Contains(out, "expects a non-negative integer") {
		t.Errorf("uint hint should explain negativity: %q", out)
	}
}

func TestHandleFlagErrorMalformedFlagSyntax(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("url", "", "target URL")
	err := fs.Parse([]string{"---url", "x"})
	if err == nil {
		t.Fatal("expected bad flag syntax error")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
	out := buf.String()
	if !strings.Contains(out, `Malformed flag "---url"`) {
		t.Errorf("malformed flag message missing: %q", out)
	}
	if !strings.Contains(out, "one or two leading dashes") {
		t.Errorf("malformed flag hint missing: %q", out)
	}
}

func TestHandleFlagErrorMultipleSuggestions(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("scan", false, "TLS/WAF deep scanner")
	fs.Bool("run", false, "load test")
	fs.String("url", "", "target URL")
	err := fs.Parse([]string{"--scn"})
	if err == nil {
		t.Fatal("expected unknown flag error")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
	out := buf.String()
	if !strings.Contains(out, "Did you mean --scan or --run?") {
		t.Errorf("multi-suggestion phrasing off: %q", out)
	}
}

func TestHandleFlagErrorUnknownFlagCaseInsensitive(t *testing.T) {
	fs, _, _ := newTestFlagSet()
	err := fs.Parse([]string{"--URL", "https://x"})
	if err == nil {
		t.Fatal("expected unknown flag error")
	}
	var buf bytes.Buffer
	HandleFlagError(&buf, Options{Command: "run", FlagSet: fs, Err: err})
	if out := buf.String(); !strings.Contains(out, "Did you mean --url?") {
		t.Errorf("case-insensitive suggestion missing: %q", out)
	}
}

func TestFlagNamesSorted(t *testing.T) {
	fs, _, _ := newTestFlagSet()
	got := FlagNames(fs)
	if len(got) != 2 || got[0] != "url" || got[1] != "users" {
		t.Errorf("FlagNames = %v, want [url users]", got)
	}
}

func TestPrintFlagList(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("url", "", "target URL (quick mode)")
	fs.Int("users", 10, "concurrent virtual users")
	fs.Bool("quiet", false, "disable live progress")
	var buf bytes.Buffer
	PrintFlagList(&buf, fs)
	out := buf.String()
	for _, want := range []string{"--url string", "--users int", "--quiet", "target URL (quick mode)", "(default 10)"} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintFlagList missing %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "--quiet  ") && !strings.Contains(out, "--quiet   ") {
		// alignment: bool flags have no type column, but must be aligned
		t.Errorf("PrintFlagList alignment off:\n%s", out)
	}
	// No (default false) shown for bool with zero default.
	if strings.Contains(out, "default false") {
		t.Errorf("bool default false should be hidden:\n%s", out)
	}
}
