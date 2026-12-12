package main

// cmd_bounty_json_test.go - the bounty verify JSON helpers.
//
// --json changes the output contract of a failed verify: a machine-readable
// report on stdout instead of prose. The flag detection must see every
// spelling, and the error report must stay valid JSON with the error text
// unescaped for HTML (it is JSON, not a page).

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/bounty"
)

func TestBountyVerifyJSONRequested(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"--package", "x", "--dir", "d"}, false},
		{[]string{"--json"}, true},
		{[]string{"-json"}, true},
		{[]string{"--json=true"}, true},
		{[]string{"--package", "x", "--json"}, true},
		{[]string{"--jsonish"}, false},
		{[]string{"--JSON"}, false},
	}
	for _, c := range cases {
		if got := bountyVerifyJSONRequested(c.args); got != c.want {
			t.Errorf("bountyVerifyJSONRequested(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

func TestEmitBountyVerifyCLIErrorJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"real error", errors.New(`bad <package> & "digest"`), `bad <package> & "digest"`},
		{"nil error", nil, "unknown error"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			res := runCommandFn(t, func() { emitBountyVerifyCLIErrorJSON(tc.err) }, "bounty", "verify")
			if res.code != 0 {
				t.Fatalf("exit = %d, want 0 (this only prints)", res.code)
			}
			var out bounty.VerificationReport
			if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
				t.Fatalf("stdout is not a verification report: %v\n%s", err, res.stdout)
			}
			if out.SchemaVersion != bounty.SchemaVersion {
				t.Errorf("schema = %q, want %q", out.SchemaVersion, bounty.SchemaVersion)
			}
			if out.Verdict != bounty.VerdictFailed {
				t.Errorf("verdict = %q, want failed", out.Verdict)
			}
			if len(out.Reasons) != 1 || out.Reasons[0] != tc.want {
				t.Errorf("reasons = %q, want [%q]", out.Reasons, tc.want)
			}
			if out.Checks == nil || len(out.Checks) != 0 {
				t.Errorf("checks = %v, want an empty (non-null) list", out.Checks)
			}
			// SetEscapeHTML(false): the text is JSON, not a page.
			if tc.err != nil && !strings.Contains(res.stdout, `<package>`) {
				t.Errorf("the error text was HTML-escaped:\n%s", res.stdout)
			}
		})
	}
}
