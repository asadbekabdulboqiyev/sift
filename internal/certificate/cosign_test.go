package certificate

// cosign_test.go - dual-officer co-signing: a second officer's approval is
// verifiable, tamper-evident, and never disturbs the primary seal.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func cosignFixture(t *testing.T) (*Certificate, *attest.Keypair, *attest.Keypair) {
	t.Helper()
	issuer, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	officer, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := stressAssessment(150, "2026-12-20T15:00:00Z", "2026-12-20T16:00:00Z")
	c, err := IssueV6(issuer, a, "", "cosign", stressInstitutional("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return c, issuer, officer
}

func TestCosignVerifiesAndKeepsPrimarySeal(t *testing.T) {
	c, _, officer := cosignFixture(t)
	payloadBefore, err := SignedPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	primarySig := c.Signature
	if err := Cosign(officer, c, "Officer Bob", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatalf("Cosign: %v", err)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify after cosign: %v", err)
	}
	if len(c.Cosignatures) != 1 || c.Cosignatures[0].Officer != "Officer Bob" {
		t.Fatalf("cosignatures = %+v", c.Cosignatures)
	}
	// The co-signature is outside the primary payload: the seal and the
	// canonical bytes are untouched.
	payloadAfter, err := SignedPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(payloadBefore) != string(payloadAfter) {
		t.Fatal("cosigning changed the primary signed payload")
	}
	if c.Signature != primarySig {
		t.Fatal("cosigning changed the primary signature")
	}
}

func TestCosignTamperRejected(t *testing.T) {
	c, _, officer := cosignFixture(t)
	if err := Cosign(officer, c, "Officer Bob", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Flip one hex nibble of the co-signature.
	sig := []byte(c.Cosignatures[0].Signature)
	if sig[0] == '0' {
		sig[0] = '1'
	} else {
		sig[0] = '0'
	}
	c.Cosignatures[0].Signature = string(sig)
	err := Verify(c)
	if err == nil || !strings.Contains(err.Error(), "cosignature") {
		t.Fatalf("Verify = %v, want a cosignature rejection", err)
	}
}

func TestCosignRejectsPrimaryKeyAndDuplicates(t *testing.T) {
	c, issuer, officer := cosignFixture(t)
	if err := Cosign(issuer, c, "Issuer Self", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatalf("Cosign itself: %v", err)
	}
	if err := Verify(c); err == nil || !strings.Contains(err.Error(), "primary signer") {
		t.Fatalf("Verify = %v, want the primary-signer rejection", err)
	}

	c, _, _ = cosignFixture(t)
	if err := Cosign(officer, c, "Officer Bob", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := Cosign(officer, c, "Officer Bob Again", "2026-12-20T17:01:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c); err == nil || !strings.Contains(err.Error(), "already co-signed") {
		t.Fatalf("Verify = %v, want the duplicate-key rejection", err)
	}

	if err := Cosign(nil, c, "x", ""); err == nil {
		t.Fatal("Cosign accepted a nil keypair")
	}
	kp, _ := attest.GenerateKeypair()
	if err := Cosign(kp, nil, "x", ""); err == nil {
		t.Fatal("Cosign accepted a nil certificate")
	}
	if err := Cosign(kp, c, "  ", ""); err == nil {
		t.Fatal("Cosign accepted an empty officer")
	}
}

func TestCosignJSONRoundTrip(t *testing.T) {
	c, _, officer := cosignFixture(t)
	if err := Cosign(officer, c, "Officer Bob", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatal(err)
	}
	raw, err := c.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cosignatures"`) {
		t.Fatal("cosignatures missing from the JSON")
	}
	back, err := VerifyBytes(raw)
	if err != nil {
		t.Fatalf("VerifyBytes after round-trip: %v", err)
	}
	if len(back.Cosignatures) != 1 {
		t.Fatalf("round-trip lost the cosignature: %+v", back.Cosignatures)
	}
	// A certificate without cosignatures marshals without the field.
	c.Cosignatures = nil
	raw, err = c.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"cosignatures"`) {
		t.Fatal("an empty cosignature list must be omitted")
	}
}
