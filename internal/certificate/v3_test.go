package certificate

// v3_test.go pins the ss-cert/v3 contract: the full finding evidence tuple is
// signed, findings canonicalize independently of input order, and tampering
// with any carried field fails verification.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func v3Assessment() Assessment {
	a := goldenAssessment()
	a.Findings = []Finding{
		{ID: "TMPL-2", Severity: "medium", Title: "Exposed panel", Evidence: "HTTP 200", URL: "https://example.test/admin", Category: "template", CWE: "CWE-200", Confidence: "confirmed", PoC: "curl -s https://example.test/admin"},
		{ID: "TMPL-1", Severity: "high", Title: "Missing HSTS", Evidence: "no header", URL: "https://example.test/", Category: "template"},
	}
	a.Counts = Counts{High: 1, Medium: 1}
	return a
}

func TestSignV3RoundTrip(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	a := v3Assessment()
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV3)
	c, err := SignV3(kp, a, bound, Envelope{SignedAt: a.SignedAt, ValidityPeriod: validityPeriod, ExperimentReference: "run-3"})
	if err != nil {
		t.Fatalf("SignV3: %v", err)
	}
	c.CertificateID = CertificateID(c)
	c.HTML = HTML(c)
	if c.Version != VersionV3 {
		t.Fatalf("version = %q, want %q", c.Version, VersionV3)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	payload, err := SignedPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"url":"https://example.test/admin"`,
		`"category":"template"`,
		`"cwe":"CWE-200"`,
		`"confidence":"confirmed"`,
		`"poc":"curl -s https://example.test/admin"`,
	} {
		if !strings.Contains(string(payload), want) {
			t.Errorf("signed payload lost %s\npayload: %s", want, payload)
		}
	}

	// Any carried field is signed: editing it after issuance fails.
	bad := *c
	bad.Assessment.Findings = append([]Finding(nil), c.Assessment.Findings...)
	bad.Assessment.Findings[0].URL = "https://evil.test/"
	if err := Verify(&bad); err == nil {
		t.Fatal("tampered v3 finding URL verified")
	}
}

// TestV3CanonicalIsOrderIndependent pins the reason v3 has its own canonical
// form: the same finding set in a different order signs identical bytes.
func TestV3CanonicalIsOrderIndependent(t *testing.T) {
	a := v3Assessment()
	b := a
	b.Findings = []Finding{a.Findings[1], a.Findings[0]}

	ca, err := canonicalV3Assessment(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canonicalV3Assessment(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("v3 canonicalization depends on input order:\n a: %s\n b: %s", ca, cb)
	}
}

// TestV2RejectsV3FieldsAsUnsigned shows why v3 exists: v2 is the frozen schema,
// so signing v3-only finding data as v2 is refused rather than emitting a
// certificate that older verifiers cannot reconstruct.
func TestV2RejectsV3FieldsAsUnsigned(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	a := v3Assessment()
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV2)
	if _, err := SignV2(kp, a, bound, Envelope{SignedAt: a.SignedAt}); err == nil || !strings.Contains(err.Error(), VersionV3) {
		t.Fatalf("SignV2 with v3 fields = %v, want a refusal pointing at %s", err, VersionV3)
	}

	// Legacy findings still sign and verify as v2.
	legacy := a
	legacy.Findings = []Finding{{ID: "F-1", Severity: "high", Title: "Missing HSTS", Evidence: "no header"}}
	legacy.Counts = Counts{High: 1}
	bound = RenderHTML(legacy, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", legacy.SignedAt, VersionV2)
	c, err := SignV2(kp, legacy, bound, Envelope{SignedAt: legacy.SignedAt})
	if err != nil {
		t.Fatalf("SignV2 legacy: %v", err)
	}
	c.CertificateID = CertificateID(c)
	c.HTML = HTML(c)
	if err := Verify(c); err != nil {
		t.Fatalf("Verify v2 legacy: %v", err)
	}
}
