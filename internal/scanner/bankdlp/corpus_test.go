package bankdlp

import (
	"strings"
	"testing"
)

// kindList renders the detected kinds as a stable comma list ("pan,pinfl").
func kindList(rep Report) string {
	ks := rep.Kinds()
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = string(k)
	}
	return strings.Join(parts, ",")
}

// TestCorpusBenignAndMalicious is the DLP regression corpus: realistic benign
// banking payloads must produce zero matches, and every planted leak must be
// detected with exactly the expected kinds.
func TestCorpusBenignAndMalicious(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want string // comma list of kinds; "" means no matches at all
	}{
		// --- benign: identifiers, timestamps and other non-card numbers ---
		{"timestamp-iso", `{"timestamp":"2026-12-20T08:50:00Z"}`, ""},
		{"epoch-seconds", `{"ts":1766220600,"event":"login"}`, ""},
		{"uuid-hex", `{"id":"123e4567-e89b-12d3-a456-426614174000"}`, ""},
		{"uuid-numeric", `{"correlation_id":"12345678-1234-1234-1234-123456789012"}`, ""},
		{"trace-id-luhn-visa", `{"trace_id":"4111111111111111"}`, ""},
		{"request-id-luhn-mc", `{"request_id":"5500000000000004"}`, ""},
		{"order-id-luhn", `order_id: 4111111111111111`, ""},
		{"span-luhn", `span=5500000000000004`, ""},
		{"invoice-luhn", `{"invoice":"4111111111111111"}`, ""},
		{"counter-pinfl-shaped", `{"counter":"53012345123456"}`, ""},
		{"phone-number", `{"phone":"+998901234567"}`, ""},
		{"amount-decimal", `{"amount":"1250000.50","currency":"UZS"}`, ""},
		{"short-balance", `{"balance":123456789012}`, ""},
		{"generic-luhn-no-bin", `order 7000000000000005`, ""},
		{"masked-uzcard", `8600 **** **** 1234`, ""},
		{"masked-visa", `4111 xxxx xxxx 1111`, ""},
		{"card-ending", `card ending 1111`, ""},
		{"invalid-luhn", `card 4111 1111 1111 1112`, ""},
		{"uzcard-bad-luhn", `8600 1234 5678 9013`, ""},
		{"long-digit-run", `{"id":"999999999999999999999999"}`, ""},
		{"hex-fragment", `{"hash":"4a4111111111111111"}`, ""},
		{"compact-date", `20261220`, ""},
		{"json-status", `{"status":"ok","code":200}`, ""},
		{"html-card-word", `<html><body><div class="card">Welcome</div></body></html>`, ""},
		{"pinfl-feb-30", `subject 53023045123456`, ""}, // 30 Feb is not a date
		{"pinfl-bad-month", `subject 53134545123456`, ""},
		{"iban-only", `iban: UZ08010011234567890123456`, "iban"},

		// --- malicious: planted cardholder data and national ids ---
		{"card-labeled-visa", `card 4111 1111 1111 1111`, "pan"},
		{"card-number-mc", `{"card_number":"5500000000000004"}`, "pan"},
		{"uzcard-account", `hisob: 8600123456789012`, "pan"},
		{"humo", `humo 9860123456789015`, "pan"},
		{"pan-labeled", `"pan":"4111111111111111"`, "pan"},
		{"visa-bare", `4111111111111111`, "pan"},
		{"visa-19-digits", `4111111111111111110`, "pan"},
		{"nested-card", `{"payment":{"card":"8600123456789012"}}`, "pan"},
		{"pinfl-labeled", `"pinfl":"51234567890123"`, "pinfl"},
		{"jshshir-labeled", `"jshshir":"30101810412345"`, "pinfl"},
		{"passport-context", `"passport":"53012345123456"`, "pinfl"},
		{"pinfl-unlabeled-plausible", `subject 53012345123456`, "pinfl"},
		{"cvv", `{"cvv":"123"}`, "cvv"},
		{"track", `%B4111111111111111^DOE/JOHN^2512101100000000000000?`, "track"},
		{"card-and-pinfl", `{"card":"4111111111111111","pinfl":"53012345123456"}`, "pan,pinfl"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := Scan([]byte(tc.in))
			if got := kindList(rep); got != tc.want {
				t.Fatalf("Scan(%q) = %q, want %q (matches: %+v)", tc.in, got, tc.want, rep.Matches)
			}
		})
	}
}

// TestCorpusRedactNeverLeaksRaw proves the redaction half of the corpus: every
// malicious input is cleaned so no raw sensitive value survives.
func TestCorpusRedactNeverLeaksRaw(t *testing.T) {
	t.Parallel()
	cases := []string{
		`card 4111 1111 1111 1111`,
		`{"card_number":"5500000000000004"}`,
		`hisob: 8600123456789012`,
		`humo 9860123456789015`,
		`"pinfl":"51234567890123"`,
		`{"cvv":"123"}`,
		`%B4111111111111111^DOE/JOHN^2512101100000000000000?`,
	}
	for _, in := range cases {
		clean, rep := Redact([]byte(in))
		if rep.Empty() {
			t.Fatalf("Redact(%q): nothing detected", in)
		}
		out := string(clean)
		for _, m := range rep.Matches {
			if m.Value != "" && strings.Contains(out, m.Value) {
				t.Fatalf("Redact(%q) still contains %q: %s", in, m.Value, out)
			}
		}
	}
}
