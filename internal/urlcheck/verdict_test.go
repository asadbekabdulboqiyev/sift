package urlcheck

import (
	"path/filepath"
	"testing"
)

func TestSignAndVerifyVerdict(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key.pem")
	r := Result{
		OK: true, Verdict: "RISKY", RiskLevel: "HIGH", RiskScore: 95,
		Summary: "bad", SimpleSummary: "danger", NormalizedURL: "http://accounts-google.com.verify-login.xyz/signin",
		Host: "accounts-google.com.verify-login.xyz", ImpersonatedBrand: "Google", OfficialDomain: "google.com",
		Signals: []string{"lookalike"}, Recommendations: []string{"do not login"},
		Checks: []Item{{Name: "HTTPS", Status: "fail", Detail: "no https"}},
	}
	sv, err := SignResult(r, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	vr := VerifySignedVerdict(sv)
	if !vr.OK {
		t.Fatalf("expected verified, got errors: %v", vr.Errors)
	}
	if vr.Verdict != "RISKY" || vr.RiskScore != 95 {
		t.Fatalf("unexpected verify result: %+v", vr)
	}

	// tamper
	sv.Verdict = "SAFE"
	sv.RiskScore = 1
	vr2 := VerifySignedVerdict(sv)
	if vr2.OK {
		t.Fatalf("expected tampered verdict to fail verification")
	}
}
