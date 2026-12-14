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
		"second seal before the real one": func(x *Certificate) {
			x.HTML = strings.Replace(x.HTML, "<body>", `<body><div class="seal">fake</div>`, 1)
		},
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

// TestBatteryQRDetEveryByte: every one of the 104 bytes of the detached
// statement matters. A flip in the digest changes the digest, one in the
// signature breaks it, one in the key id changes the id. 104 cases.
func TestBatteryQRDetEveryByte(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV5(kp, validAssessment(), "", "battery-bytes")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.QRDet)
	if err != nil || len(raw) != 104 {
		t.Fatalf("qr_det: %v (%d bytes)", err, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		mut := append([]byte(nil), raw...)
		mut[i] ^= 0x01
		switch {
		case i < 32:
			if bytes.Equal(mut[:32], raw[:32]) {
				t.Fatalf("byte %d: the digest did not change", i)
			}
		case i < 96:
			if ed25519.Verify(kp.Public, raw[:32], mut[32:96]) {
				t.Fatalf("byte %d: the signature still verifies", i)
			}
		default:
			if bytes.Equal(mut[96:], raw[96:]) {
				t.Fatalf("byte %d: the key id did not change", i)
			}
		}
	}
}

// TestBatteryPageEdits: any visible edit of the printable page, annex
// included, is refused; the genuine page is accepted.
func TestBatteryPageEdits(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV4(kp, validAssessment(), "", "battery-edits")
	if err != nil {
		t.Fatal(err)
	}
	page := HTML(c)
	if err := VerifyEmbeddedPage(page, c); err != nil {
		t.Fatalf("genuine: %v", err)
	}
	edits := map[string][2]string{
		"h1":             {"Security Assessment Certificate", "Security Assessment Certificate!"},
		"target":         {"https://example.com", "https://example.org"},
		"issuer":         {"QA Lead", "QA Lead X"},
		"verdict":        {"PASS", "PASX"},
		"annex heading":  {"<h2>Findings</h2>", "<h2>Findings X</h2>"},
		"annex severity": {`<span class="sev">HIGH</span>`, `<span class="sev">LOW</span>`},
		"closing body":   {"</body>", " </body>"},
	}
	for name, e := range edits {
		edited := strings.Replace(page, e[0], e[1], 1)
		if edited == page {
			t.Fatalf("%s: %q not found in the page", name, e[0])
		}
		if err := VerifyEmbeddedPage(edited, c); err == nil {
			t.Fatalf("%s: an edited page was accepted", name)
		}
	}
}

// TestBatteryV5FieldEdits: every signed field of v5 fails when edited.
func TestBatteryV5FieldEdits(t *testing.T) {
	kp := batteryKey(t)
	c, err := IssueV5(kp, validAssessment(), "", "battery-fields")
	if err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(*Certificate){
		"validity_period": func(x *Certificate) { x.ValidityPeriod = "1 hour" },
		"signed_at":       func(x *Certificate) { x.SignedAt = "2027-01-01T00:00:00Z" },
		"assessment target": func(x *Certificate) {
			x.Assessment.Target = "https://evil.example/"
		},
		"grade":             func(x *Certificate) { x.Assessment.Grade = "A" },
		"risk":              func(x *Certificate) { x.Assessment.RiskScore = 0 },
		"public_key":        func(x *Certificate) { x.PublicKey = strings.Repeat("ab", 32) },
		"seal_template_sha": func(x *Certificate) { x.SealTemplateSHA = strings.Repeat("0", 64) },
		"verify_url":        func(x *Certificate) { x.VerifyURL = "https://evil.example/" },
		"organization":      func(x *Certificate) { x.Organization = "Someone Else" },
	}
	for name, edit := range edits {
		bad := *c
		edit(&bad)
		if err := Verify(&bad); err == nil {
			t.Fatalf("%s: an edited certificate was accepted", name)
		}
	}
}

// TestBatteryWitnessShape: the target's epoch list is validated before any
// signature is checked.
func TestBatteryWitnessShape(t *testing.T) {
	const k = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ok := attest.Witness{Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 0, Nonce: "aabbccdd", Count: 0}, {Epoch: 1, Nonce: "11223344", Count: 5}}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a valid list was rejected: %v", err)
	}
	bad := map[string]attest.Witness{
		"no epochs":       {Key: k},
		"short key":       {Key: "ab", Epochs: ok.Epochs},
		"duplicate nonce": {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "aabbccdd"}, {Epoch: 2, Nonce: "aabbccdd"}}},
		"decreasing":      {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 2, Nonce: "aabbccdd"}, {Epoch: 1, Nonce: "11223344"}}},
		"same epoch":      {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "aabbccdd"}, {Epoch: 1, Nonce: "11223344"}}},
		"short nonce":     {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "aabb"}}},
		"uppercase nonce": {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "AABBCCDD"}}},
		"odd nonce":       {Key: k, Epochs: []attest.WitnessEpoch{{Epoch: 1, Nonce: "aabbccd"}}},
	}
	for name, w := range bad {
		if err := w.Validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
