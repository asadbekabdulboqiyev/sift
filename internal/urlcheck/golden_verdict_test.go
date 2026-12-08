package urlcheck

// golden_verdict_test.go — frozen signed-verdict encoding (audit W7).
// Captured 2026-12-08; verdict signatures cover these exact bytes.

import "testing"

func TestGoldenCanonicalVerdictBytes(t *testing.T) {
	v := SignedVerdict{
		Kind:              "sift-url-safety-verdict",
		Version:           "1",
		VerdictID:         "urlv_0123456789abcdef1710000000",
		IssuedAt:          "2026-01-02T03:04:05Z",
		NormalizedURL:     "https://example.test/path",
		FinalURL:          "https://example.test/final",
		Host:              "example.test",
		Verdict:           "SAFE",
		RiskLevel:         "LOW",
		RiskScore:         5,
		Summary:           "No issues found.",
		SimpleSummary:     "Looks safe.",
		ImpersonatedBrand: "",
		OfficialDomain:    "example.test",
		Signals:           []string{"https-ok"},
		Recommendations:   []string{"Keep updated."},
		ChecksDigest:      "deadbeef",
		PublicKeyHex:      "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
		Signature:         "should-not-appear-in-canonical",
	}
	got, err := canonicalVerdictBytes(v)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"checks_digest":"deadbeef","final_url":"https://example.test/final","host":"example.test","issued_at":"2026-01-02T03:04:05Z","kind":"sift-url-safety-verdict","normalized_url":"https://example.test/path","official_domain":"example.test","public_key_hex":"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0","recommendations":["Keep updated."],"risk_level":"LOW","risk_score":5,"signals":["https-ok"],"signature":"","simple_summary":"Looks safe.","summary":"No issues found.","verdict":"SAFE","verdict_id":"urlv_0123456789abcdef1710000000","version":"1"}`
	if string(got) != want {
		t.Fatalf("canonical verdict encoding changed.\n got: %s\nwant: %s", got, want)
	}
}
