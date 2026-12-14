package certificate

// battery_test.go - the adversarial battery over the hardening added on
// 2026-12-13/14: the detached QR statement, the visible-page binding, the v5
// seal-template binding and the embedded-certificate binding. Each case is an
// attack that must be refused, not just a happy path.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

func batteryKey(t *testing.T) *attest.Keypair {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// TestBatteryDetachedQRStatement: the QR carries hash | signature | key id.
func TestBatteryDetachedQRStatement(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV5(kp, validAssessment(), "", "battery-qr")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.QRDet)
	if err != nil || len(raw) != 104 {
		t.Fatalf("qr_det: %v (%d bytes)", err, len(raw))
	}
	digest, sig, id := raw[:32], raw[32:96], raw[96:]
	if hex.EncodeToString(digest) != c.Assessment.DocumentSHA {
		t.Fatal("the QR digest is not the signed document hash")
	}
	if !bytes.Equal(id, kp.Public[:8]) {
		t.Fatal("the key id is not the issuer key's first 8 bytes")
	}
	if !ed25519.Verify(kp.Public, digest, sig) {
		t.Fatal("the genuine signature does not verify")
	}

	// One flipped bit must fail.
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0x01
	if ed25519.Verify(kp.Public, digest, bad) {
		t.Fatal("a flipped bit verified")
	}

	// Another certificate's signature must not verify over this digest.
	other := validAssessment()
	other.Target = "https://other.example/different"
	c2, err := IssueV5(kp, other, "", "battery-qr-2")
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := base64.RawURLEncoding.DecodeString(c2.QRDet)
	if bytes.Equal(digest, raw2[:32]) {
		t.Fatal("two certificates share a digest")
	}
	if ed25519.Verify(kp.Public, digest, raw2[32:96]) {
		t.Fatal("another certificate's signature verified over this digest")
	}

	// The URL plus the statement must still fit the seal encoder.
	if _, err := sealqr.DataURI(DefaultVerifyURL+"#det="+c.QRDet, sealqr.ECM, 4); err != nil {
		t.Fatalf("the det URL does not fit the QR encoder: %v", err)
	}
}

// TestBatteryVisiblePageBinding: the printable page must be the signed one,
// annex included. The seal itself is v5's job, not this check's.
func TestBatteryVisiblePageBinding(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV4(kp, validAssessment(), "", "battery-page")
	if err != nil {
		t.Fatal(err)
	}
	page := HTML(c)
	if err := VerifyEmbeddedPage(page, c); err != nil {
		t.Fatalf("the genuine page was rejected: %v", err)
	}

	for name, edit := range map[string]func(string) string{
		"body":  func(p string) string { return strings.Replace(p, "<h1>", "<h1>EDITED ", 1) },
		"annex": func(p string) string { return strings.Replace(p, "<h2>Findings</h2>", "<h2>Findings EDITED</h2>", 1) },
	} {
		edited := edit(page)
		if edited == page {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if err := VerifyEmbeddedPage(edited, c); err == nil {
			t.Fatalf("an altered %s was accepted", name)
		}
	}

	// A seal edit stays outside this check (documented); v5 catches it.
	sealEdit := strings.Replace(page, `<div class="stamp">`, `<div class="stamp">EXTRA `, 1)
	if sealEdit == page {
		t.Fatal("the stamp edit did not apply")
	}
	if err := VerifyEmbeddedPage(sealEdit, c); err != nil {
		t.Fatalf("the seal is outside the page binding by construction: %v", err)
	}
}

// TestBatteryV5Bindings: everything v5 signs must fail when edited.
func TestBatteryV5Bindings(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV5(kp, validAssessment(), "", "battery-v5")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("the genuine v5 certificate was rejected: %v", err)
	}

	cases := map[string]func(*Certificate){
		"verify_url":   func(x *Certificate) { x.VerifyURL = "https://evil.example/" },
		"organization": func(x *Certificate) { x.Organization = "Someone Else" },
		"seal stamp":   func(x *Certificate) { x.HTML = strings.Replace(x.HTML, "tamper-evident", "tamper-EVIDENT", 1) },
		"seal added text": func(x *Certificate) {
			x.HTML = strings.Replace(x.HTML, `<div class="stamp">`, `<div class="stamp">VERIFIED BY SOMEONE ELSE`, 1)
		},
		"empty document": func(x *Certificate) { x.HTML = "" },
	}
	for name, edit := range cases {
		bad := *c
		edit(&bad)
		if err := Verify(&bad); err == nil {
			t.Fatalf("an edited %s was accepted", name)
		}
	}

	// The embedded certificate JSON is bound separately from the template.
	block := sealDataBlockRE.FindString(extractSealBlock(c.HTML))
	if block == "" {
		t.Fatal("no embedded certificate")
	}
	open := strings.Index(block, ">")
	closeTag := strings.LastIndex(block, "</script>")
	innerRaw, err := base64.StdEncoding.DecodeString(block[open+1 : closeTag])
	if err != nil {
		t.Fatal(err)
	}
	var inner Certificate
	if err := json.Unmarshal(innerRaw, &inner); err != nil {
		t.Fatal(err)
	}
	inner.Assessment.Target = "https://evil.example/swapped"
	edited, err := json.Marshal(&inner)
	if err != nil {
		t.Fatal(err)
	}
	swap := *c
	swap.HTML = strings.Replace(c.HTML, block, block[:open+1]+base64.StdEncoding.EncodeToString(edited)+block[closeTag:], 1)
	if swap.HTML == c.HTML {
		t.Fatal("the data block was not found")
	}
	if err := Verify(&swap); err == nil || !strings.Contains(err.Error(), "embedded certificate") {
		t.Fatalf("a swapped embedded certificate was not rejected: %v", err)
	}

	// Older versions are untouched by v5.
	v4, err := IssueV4(kp, validAssessment(), "", "battery-v4")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(v4); err != nil {
		t.Fatalf("v4 after v5: %v", err)
	}
}
