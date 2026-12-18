package siem

import (
	"strings"
	"testing"
	"time"
)

func TestCEFExact(t *testing.T) {
	ev := Event{
		Timestamp: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		Source:    "sift",
		Severity:  "high",
		Message:   "certificate issued",
		Fields: map[string]string{
			"event":   "certificate.issued",
			"cert_id": "abc123",
			"tenant":  "bank-a",
			"z_last":  "1",
			"a_first": "2",
		},
	}
	want := `CEF:0|Sift|Sift|0.19|certificate.issued|certificate issued|8|rt=1797588000000 a_first=2 cert_id=abc123 tenant=bank-a z_last=1`
	if got := CEF(ev); got != want {
		t.Fatalf("CEF:\n got %q\nwant %q", got, want)
	}
}

func TestCEFEscaping(t *testing.T) {
	ev := Event{
		Timestamp: time.Unix(0, 0).UTC(),
		Source:    "src|with\\pipe",
		Severity:  "low",
		Message:   "line1\nline2|x",
		Fields:    map[string]string{"k=": "v=\\\nnext"},
	}
	got := CEF(ev)
	for _, bad := range []string{"src|with", "\n"} {
		if strings.Contains(strings.ReplaceAll(got, `\|`, ""), bad) {
			t.Fatalf("CEF %q contains unescaped %q", got, bad)
		}
	}
	if !strings.Contains(got, `k\==v\=\\\nnext`) {
		t.Fatalf("extension not escaped: %q", got)
	}
}

func TestCEFSeverity(t *testing.T) {
	cases := map[string]int{"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1, "": 5, "7": 7, "nonsense": 5}
	for in, want := range cases {
		if got := CEFSeverity(in); got != want {
			t.Errorf("CEFSeverity(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestCEFDeterministic(t *testing.T) {
	ev := Event{Timestamp: time.Unix(123, 0).UTC(), Source: "s", Severity: "low", Message: "m",
		Fields: map[string]string{"b": "2", "a": "1", "c": "3"}}
	first := CEF(ev)
	for i := 0; i < 20; i++ {
		if got := CEF(ev); got != first {
			t.Fatalf("CEF is not deterministic:\n%s\n%s", first, got)
		}
	}
}
