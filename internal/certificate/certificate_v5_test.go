package certificate

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func issueValidV5(t *testing.T) *Certificate {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV5(kp, validAssessment(), "", "exp-v5")
	if err != nil {
		t.Fatalf("IssueV5: %v", err)
	}
	return c
}

func TestIssueV5Verifies(t *testing.T) {
	c := issueValidV5(t)
	if c.Version != VersionV5 {
		t.Fatalf("version = %q, want %q", c.Version, VersionV5)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(c.SealTemplateSHA) != 64 {
		t.Fatalf("seal template hash = %q", c.SealTemplateSHA)
	}
}

// The signed payload covers the display fields v4 left unsigned.
func TestV5SignsDisplayFields(t *testing.T) {
	c := issueValidV5(t)
	for name, edit := range map[string]func(*Certificate){
		"verify_url":   func(x *Certificate) { x.VerifyURL = "https://evil.example/verify/" },
		"organization": func(x *Certificate) { x.Organization = "Someone Else" },
	} {
		spoof := *c
		edit(&spoof)
		if err := Verify(&spoof); err == nil {
			t.Fatalf("an edited %s was accepted", name)
		}
	}
}

// IssueV5Display signs the display fields it is given: they survive
// verification, and editing either of them afterwards fails.
func TestIssueV5DisplaySignsGivenFields(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV5Display(kp, validAssessment(), "", "exp-v5-display", " https://sift.example/verify ", " QA & Co <qa@example.com> ")
	if err != nil {
		t.Fatalf("IssueV5Display: %v", err)
	}
	if c.VerifyURL != "https://sift.example/verify" || c.Organization != "QA & Co <qa@example.com>" {
		t.Fatalf("display fields not set: %q %q", c.VerifyURL, c.Organization)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for name, edit := range map[string]func(*Certificate){
		"verify_url":   func(x *Certificate) { x.VerifyURL = "https://evil.example/verify/" },
		"organization": func(x *Certificate) { x.Organization = "Someone Else" },
	} {
		spoof := *c
		edit(&spoof)
		if err := Verify(&spoof); err == nil {
			t.Fatalf("an edited %s was accepted", name)
		}
	}
}

// Editing seal text (which the document hash excludes) fails the seal binding.
func TestV5RejectsSealEdits(t *testing.T) {
	c := issueValidV5(t)
	edited := *c
	edited.HTML = strings.Replace(c.HTML, "tamper-evident", "tamper-EVIDENT", 1)
	if edited.HTML == c.HTML {
		t.Fatal("the seal text was not found in the page")
	}
	err := Verify(&edited)
	if err == nil || !strings.Contains(err.Error(), "seal was altered") {
		t.Fatalf("a seal edit was not rejected by the seal binding: %v", err)
	}

	// Adding text to the seal is what v4 could not detect.
	added := *c
	added.HTML = strings.Replace(c.HTML, `<div class="stamp">`, `<div class="stamp">VERIFIED BY SOMEONE ELSE`, 1)
	if added.HTML == c.HTML {
		t.Fatal("the stamp was not found")
	}
	if err := Verify(&added); err == nil {
		t.Fatal("text added to the seal was accepted")
	}
}

// Older versions keep verifying after v5 exists.
func TestV5DoesNotDisturbOldVersions(t *testing.T) {
	kp, _ := attest.GenerateKeypair()
	v4, err := IssueV4(kp, validAssessment(), "", "exp-v4")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(v4); err != nil {
		t.Fatalf("v4 after v5: %v", err)
	}
}

// The embedded certificate JSON is normalized out of the seal template (it
// carries the signature), so it is bound separately: swapping it must fail.
func TestV5RejectsAnEmbeddedCertificateSwap(t *testing.T) {
	c := issueValidV5(t)
	block := sealDataBlockRE.FindString(extractSealBlock(c.HTML))
	if block == "" {
		t.Fatal("no embedded certificate in the seal")
	}
	open := strings.Index(block, ">")
	close := strings.LastIndex(block, "</script>")
	raw, err := base64.StdEncoding.DecodeString(block[open+1 : close])
	if err != nil {
		t.Fatal(err)
	}
	var inner map[string]any
	if err := json.Unmarshal(raw, &inner); err != nil {
		t.Fatal(err)
	}
	// A field that IS in the signed payload (the signature is not).
	inner["assessment"].(map[string]any)["target"] = "https://evil.example/swapped"
	edited, err := json.Marshal(inner)
	if err != nil {
		t.Fatal(err)
	}
	newBlock := block[:open+1] + base64.StdEncoding.EncodeToString(edited) + block[close:]
	page := strings.Replace(c.HTML, block, newBlock, 1)
	if page == c.HTML {
		t.Fatal("the data block was not found in the page")
	}
	bad := *c
	bad.HTML = page
	err = Verify(&bad)
	if err == nil || !strings.Contains(err.Error(), "embedded certificate") {
		t.Fatalf("a swapped embedded certificate was not rejected: %v", err)
	}
}
