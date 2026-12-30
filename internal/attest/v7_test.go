package attest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// fixedSalts is a deterministic salt source: 32 bytes per leaf, all distinct.
func fixedSalts(n int) []byte {
	out := make([]byte, 0, 32*n)
	for i := 0; i < n; i++ {
		salt := bytes.Repeat([]byte{byte(i + 1)}, 32)
		out = append(out, salt...)
	}
	return out
}

func testRedactedClaims() []Claim {
	return []Claim{
		{Name: "grade", Value: "A"},
		{Name: "sla:p99_ms", Value: "184"},
		{Name: "sla:max_safe_rps", Value: "450"},
		{Name: "compliance:pci-dss:3.4.1", Value: "PASS"},
		{Name: "compliance:pci-dss:6.2.4", Value: "FAIL"},
		{Name: "finding:high:sqli", Value: "https://bank.uz/api/transfer?id=1' OR 1=1 -- stack: db.Query"},
		{Name: "evidence:merkle_root", Value: "deadbeef"},
	}
}

func buildTestBundle(t *testing.T, claims []Claim, disclose []string) (*RedactedBundle, *Keypair) {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildRedacted(claims, disclose, kp, RedactedOptions{
		Issuer:    "Sift assessment",
		CreatedAt: "2026-12-21T00:00:00Z",
		Rand:      bytes.NewReader(fixedSalts(len(claims))),
	})
	if err != nil {
		t.Fatalf("BuildRedacted: %v", err)
	}
	return b, kp
}

func TestRedactedRoundTrip(t *testing.T) {
	b, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla", "compliance"})
	if err := VerifyRedacted(b); err != nil {
		t.Fatalf("VerifyRedacted: %v", err)
	}
	if b.Format != RedactedFormat || b.LeafCount != 7 || b.Grade != "A" {
		t.Fatalf("header = %+v", b)
	}
	// grade + 2 sla + 2 compliance = 5 disclosed; findings and evidence stay blinded.
	if len(b.Disclosed) != 5 {
		names := []string{}
		for _, d := range b.Disclosed {
			names = append(names, d.Name)
		}
		t.Fatalf("disclosed %d claims (%v), want 5", len(b.Disclosed), names)
	}
	for _, d := range b.Disclosed {
		if strings.HasPrefix(d.Name, "finding") || strings.HasPrefix(d.Name, "evidence") {
			t.Fatalf("%s should be blinded", d.Name)
		}
	}
}

func TestRedactedGradeAlwaysDisclosed(t *testing.T) {
	// Even with no patterns the grade is disclosed: the signed grade field
	// must be checkable against the tree.
	b, _ := buildTestBundle(t, testRedactedClaims(), nil)
	if len(b.Disclosed) != 1 || b.Disclosed[0].Name != GradeClaim {
		t.Fatalf("disclosed = %+v, want only grade", b.Disclosed)
	}
	if err := VerifyRedacted(b); err != nil {
		t.Fatalf("VerifyRedacted: %v", err)
	}
}

func TestRedactedBlindsSensitiveLeaves(t *testing.T) {
	b, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla"})
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"bank.uz", "OR 1=1", "db.Query", "pci-dss", "deadbeef"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("blinded material %q leaked into the bundle", secret)
		}
	}
	for _, public := range []string{"sla:p99_ms", "184"} {
		if !bytes.Contains(raw, []byte(public)) {
			t.Errorf("disclosed material %q is missing from the bundle", public)
		}
	}
}

func TestRedactedDeterministic(t *testing.T) {
	a, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla"})
	b, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla"})
	// Same claims, same salts, fresh key: everything but the key material must
	// be identical.
	aPub, bPub := a.PublicKey, b.PublicKey
	a.PublicKey, b.PublicKey, a.KeyID, b.KeyID, a.Signature, b.Signature = "", "", "", "", "", ""
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatalf("two runs differ:\n%s\n%s", ja, jb)
	}
	if aPub == bPub {
		t.Fatal("two GenerateKeypair calls returned the same key")
	}
}

func TestRedactedRejectsTampering(t *testing.T) {
	base, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla", "compliance"})
	cases := []struct {
		name   string
		mutate func(b *RedactedBundle)
		want   string
	}{
		{"root", func(b *RedactedBundle) { b.Root = strings.Repeat("ab", 32) }, "signature is invalid"},
		{"grade field", func(b *RedactedBundle) { b.Grade = "F" }, "signature is invalid"},
		{"issuer", func(b *RedactedBundle) { b.Issuer = "Someone else" }, "signature is invalid"},
		{"leaf count", func(b *RedactedBundle) { b.LeafCount++ }, "signature is invalid"},
		{"created at", func(b *RedactedBundle) { b.CreatedAt = "2027-01-01T00:00:00Z" }, "signature is invalid"},
		{"signature", func(b *RedactedBundle) { b.Signature = strings.Repeat("0", 128) }, "signature is invalid"},
		{"public key", func(b *RedactedBundle) { b.PublicKey = strings.Repeat("0", 64) }, "key_id does not match"},
		{"claim value", func(b *RedactedBundle) { b.Disclosed[1].Value = "999" }, "not committed"},
		{"claim salt", func(b *RedactedBundle) { b.Disclosed[1].Salt = strings.Repeat("00", 32) }, "not committed"},
		{"claim index", func(b *RedactedBundle) { b.Disclosed[1].Index = 2 }, "not committed"},
		{"proof truncated", func(b *RedactedBundle) { b.Disclosed[1].Proof = b.Disclosed[1].Proof[1:] }, "proof depth"},
		{"proof padded", func(b *RedactedBundle) {
			b.Disclosed[1].Proof = append(b.Disclosed[1].Proof, strings.Repeat("00", 32))
		}, "proof depth"},
		{"proof sibling", func(b *RedactedBundle) { b.Disclosed[1].Proof[0] = strings.Repeat("00", 32) }, "not committed"},
		{"duplicate index", func(b *RedactedBundle) { b.Disclosed[2].Index = b.Disclosed[1].Index }, "repeated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := *base
			b.Disclosed = append([]Disclosure(nil), base.Disclosed...)
			for i := range b.Disclosed {
				b.Disclosed[i].Proof = append([]string(nil), base.Disclosed[i].Proof...)
			}
			tc.mutate(&b)
			err := VerifyRedacted(&b)
			if err == nil {
				t.Fatal("tampered bundle verified")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestRedactedProofsCheckedEvenWhenSignatureIsFresh(t *testing.T) {
	// A producer (or an attacker holding the key) can sign any header; the
	// inclusion proofs must still bind every disclosed claim to the root.
	b, kp := buildTestBundle(t, testRedactedClaims(), []string{"grade", "sla"})
	b.Disclosed[1].Value = "forged"
	sig, err := Sign(kp, RedactedMessage(b))
	if err != nil {
		t.Fatal(err)
	}
	b.Signature = hex.EncodeToString(sig)
	if err := VerifyRedacted(b); err == nil || !strings.Contains(err.Error(), "not committed") {
		t.Fatalf("err = %v", err)
	}
}

func TestRedactedRejectsGradeNotMatchingSignedField(t *testing.T) {
	// Rewrite the disclosed grade value to another string with the same tree:
	// the proof fails, so the mismatch is caught as uncommitted.
	b, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade"})
	b.Disclosed[0].Value = "F"
	if err := VerifyRedacted(b); err == nil || !strings.Contains(err.Error(), "not committed") {
		t.Fatalf("err = %v", err)
	}
	// A bundle whose signature is valid but whose grade field was edited is
	// caught by the signature check.
	base, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade"})
	base.Grade = "F"
	if err := VerifyRedacted(base); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err = %v", err)
	}
}

func TestRedactedRejectsMissingGrade(t *testing.T) {
	claims := []Claim{{Name: "sla:p99_ms", Value: "1"}}
	kp, _ := GenerateKeypair()
	if _, err := BuildRedacted(claims, nil, kp, RedactedOptions{Issuer: "x"}); err == nil {
		t.Fatal("a claim set without grade was accepted")
	}
	two := []Claim{{Name: GradeClaim, Value: "A"}, {Name: GradeClaim, Value: "B"}}
	if _, err := BuildRedacted(two, nil, kp, RedactedOptions{Issuer: "x"}); err == nil {
		t.Fatal("two grade claims were accepted")
	}
}

func TestRedactedRejectsBadInput(t *testing.T) {
	kp, _ := GenerateKeypair()
	opts := RedactedOptions{Issuer: "x", Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 4096))}
	for name, claims := range map[string][]Claim{
		"empty":     nil,
		"nul name":  {{Name: "grade\x00x", Value: "A"}},
		"nul value": {{Name: GradeClaim, Value: "A\x00B"}},
	} {
		if _, err := BuildRedacted(claims, nil, kp, opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := []Claim{{Name: GradeClaim, Value: "A"}}
	if _, err := BuildRedacted(good, nil, nil, opts); err == nil {
		t.Error("nil keypair accepted")
	}
	if _, err := BuildRedacted(good, nil, kp, RedactedOptions{}); err == nil {
		t.Error("empty issuer accepted")
	}
	if _, err := BuildRedacted(good, nil, kp, RedactedOptions{Issuer: "x", CreatedAt: "yesterday"}); err == nil {
		t.Error("bad timestamp accepted")
	}
	if _, err := BuildRedacted(good, nil, kp, RedactedOptions{Issuer: "x", Rand: bytes.NewReader([]byte{1})}); err == nil {
		t.Error("short salt source accepted")
	}
}

func TestProofDepth(t *testing.T) {
	want := map[int]int{0: 0, 1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 8: 3, 9: 4, 16: 4, 17: 5}
	for n, d := range want {
		if got := ProofDepth(n); got != d {
			t.Errorf("ProofDepth(%d) = %d, want %d", n, got, d)
		}
	}
}

func TestRedactedSingleLeaf(t *testing.T) {
	kp, _ := GenerateKeypair()
	b, err := BuildRedacted([]Claim{{Name: GradeClaim, Value: "A"}}, nil, kp, RedactedOptions{
		Issuer: "x", CreatedAt: "2026-12-21T00:00:00Z", Rand: bytes.NewReader(bytes.Repeat([]byte{7}, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Disclosed[0].Proof) != 0 {
		t.Fatalf("single leaf proof = %v, want empty", b.Disclosed[0].Proof)
	}
	if err := VerifyRedacted(b); err != nil {
		t.Fatalf("VerifyRedacted: %v", err)
	}
}

func TestIsRedactedBundle(t *testing.T) {
	b, _ := buildTestBundle(t, testRedactedClaims(), []string{"grade"})
	raw, _ := json.Marshal(b)
	if !IsRedactedBundle(raw) {
		t.Fatal("v7 bundle not recognised")
	}
	if IsRedactedBundle([]byte(`{"format":"ss-cert/v6"}`)) || IsRedactedBundle([]byte(`not json`)) {
		t.Fatal("non-v7 input recognised")
	}
}

func TestRedactedMessageGolden(t *testing.T) {
	b := &RedactedBundle{
		Root:      strings.Repeat("ab", 32),
		Grade:     "A",
		LeafCount: 7,
		Issuer:    "Sift assessment",
		CreatedAt: "2026-12-21T00:00:00Z",
	}
	want := "ss-cert/v7\x00" + strings.Repeat("ab", 32) + "\x00A\x007\x00Sift assessment\x002026-12-21T00:00:00Z"
	if got := string(RedactedMessage(b)); got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
}
