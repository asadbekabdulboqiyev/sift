package shared

import "testing"

func TestParseOWASPSeverity(t *testing.T) {
	cases := []struct {
		in        string
		wantSev   string
		wantTitle string
	}{
		{"[HIGH] Missing HSTS header", "high", "Missing HSTS header"},
		{"[critical] SQL injection", "critical", "SQL injection"},
		{"[Info] Server banner disclosed", "info", "Server banner disclosed"},
		{"  [MEDIUM]  Weak TLS  ", "medium", "Weak TLS"},
		{"Unprefixed observation", "info", "Unprefixed observation"},
		{"[bogus] Not a severity", "info", "[bogus] Not a severity"},
		{"[] empty bracket", "info", "[] empty bracket"},
		{"", "info", ""},
	}
	for _, c := range cases {
		sev, title := ParseOWASPSeverity(c.in)
		if sev != c.wantSev || title != c.wantTitle {
			t.Errorf("ParseOWASPSeverity(%q) = (%q,%q), want (%q,%q)", c.in, sev, title, c.wantSev, c.wantTitle)
		}
	}
}

func TestSplitEvidenceConfidence(t *testing.T) {
	cases := []struct {
		in       string
		wantConf string
		wantRest string
	}{
		{"confidence=high; observed payload", "high", "observed payload"},
		{"confidence=heuristic; x; y", "heuristic", "x; y"},
		{"confidence=confirmed", "confirmed", ""},
		{"no prefix here", "", "no prefix here"},
		{"", "", ""},
	}
	for _, c := range cases {
		conf, rest := SplitEvidenceConfidence(c.in)
		if conf != c.wantConf || rest != c.wantRest {
			t.Errorf("SplitEvidenceConfidence(%q) = (%q,%q), want (%q,%q)", c.in, conf, rest, c.wantConf, c.wantRest)
		}
	}
}

func TestOWASPStatusSharedRule(t *testing.T) {
	cases := []struct {
		status   string
		coverage int
		want     string
	}{
		{"PASS", 0, "NOT TESTED"},
		{"PASS", 3, "PASS"},
		{"FAIL", 1, "FAIL"},
		{"WARNING", 2, "WARNING"},
		{"", 5, "NOT TESTED"},
		{"NOT TESTED", 5, "NOT TESTED"},
		{"GARBAGE", 5, "NOT TESTED"},
	}
	for _, c := range cases {
		if got := OWASPStatus(c.status, c.coverage); got != c.want {
			t.Errorf("OWASPStatus(%q,%d) = %q, want %q", c.status, c.coverage, got, c.want)
		}
	}
}
