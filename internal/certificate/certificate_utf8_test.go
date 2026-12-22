package certificate

// certificate_utf8_test.go - the signed string must be the stored string.
//
// A raw byte (a Latin-1 header value, say) used to issue fine but block the
// PDF export: encoding/json writes invalid UTF-8 as the \ufffd escape, which
// reads back as the literal replacement rune, so the certificate embedded in
// its own page never matched the in-memory one. Issue now normalizes before
// signing, so both byte forms are identical.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func TestInvalidUTF8StillExportsAVerifiablePDF(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := stressAssessment(3, "2026-12-19T15:44:01Z", "2026-12-19T16:46:04.5Z")
	a.Findings[0].Title = string([]byte{0xff, 0xfe})
	a.Findings[0].Evidence = "header value " + string([]byte{0xc3, 0x28}) // one truncated rune
	c, err := IssueV6(kp, a, "", "utf8", DefaultInstitutional(a, "Sift assessment"))
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}
	// The in-memory certificate is exactly the one its own page carries.
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	data, err := RenderPDF(c)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if !strings.HasPrefix(string(data), "%PDF-") {
		t.Fatal("export is not a PDF")
	}
	if _, err := VerifyPDF(data, nil, false); err != nil {
		t.Fatalf("the printed copy does not verify: %v", err)
	}
}
