package certificate

// certificate_v4_test.go — ss-cert/v4 keeps v3's signed payload semantics and
// changes only the bound layout, and v3 documents keep verifying against their
// frozen renderer.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func issueValidV4(t *testing.T) *Certificate {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	c, err := IssueV4(kp, validAssessment(), strings.Repeat("a", 64), "exp-ref")
	if err != nil {
		t.Fatalf("IssueV4: %v", err)
	}
	return c
}

func TestIssueV4ProducesV4(t *testing.T) {
	c := issueValidV4(t)
	if c.Version != VersionV4 {
		t.Fatalf("version = %q, want %q", c.Version, VersionV4)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// The signed payload of a v4 certificate is its v3 payload with the version
// string changed: same assessment bytes, same envelope fields.
func TestV4PayloadIsV3PayloadWithVersion(t *testing.T) {
	c := issueValidV4(t)
	v4Payload, err := SignedPayload(c)
	if err != nil {
		t.Fatalf("SignedPayload(v4): %v", err)
	}
	v3 := *c
	v3.Version = VersionV3
	v3Payload, err := SignedPayload(&v3)
	if err != nil {
		t.Fatalf("SignedPayload(v3): %v", err)
	}
	want := strings.Replace(string(v4Payload), `"version":"ss-cert/v4"`, `"version":"ss-cert/v3"`, 1)
	if want != string(v3Payload) {
		t.Fatal("v4 payload is not the v3 payload with the version changed")
	}
}

// v4 renders fixed A4 sheets: the certificate page plus one sheet per annex
// chunk, each exactly one page tall and never clipped.
func TestV4RenderIsPaginated(t *testing.T) {
	c := issueValidV4(t)
	doc := HTML(c)
	if strings.Count(doc, `class="sheet"`) != 1 || strings.Count(doc, `class="sheet annex"`) != 1 {
		t.Fatalf("want 1 certificate sheet + 1 annex sheet, got %d + %d",
			strings.Count(doc, `class="sheet"`), strings.Count(doc, `class="sheet annex"`))
	}
	if strings.Contains(doc, `.sheet.page1`) {
		t.Fatal("v4 must not use the v3 layout classes")
	}
	// The seal still displays every value the verifier requires.
	if !sealDisplaysSignedValues(c) {
		t.Fatal("the v4 seal does not display the signed values")
	}
}

// A tampered v4 page fails: the body hash no longer matches.
func TestV4RejectsTamperedBody(t *testing.T) {
	c := issueValidV4(t)
	c.HTML = strings.Replace(c.HTML, "Security Assessment Certificate", "Security Assessment Certificate<b>x</b>", 1)
	if err := Verify(c); err == nil {
		t.Fatal("a tampered v4 body verified")
	}
}

// v3 documents keep verifying: the v3 renderer is frozen.
func TestV3StillVerifiesAfterV4(t *testing.T) {
	c := issueValid(t)
	if c.Version != VersionV3 {
		t.Fatalf("version = %q, want %q", c.Version, VersionV3)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("v3 Verify after v4 exists: %v", err)
	}
	if !strings.Contains(c.HTML, `.sheet.annex`) {
		t.Fatal("the v3 renderer changed: the annex classes are missing")
	}
}
