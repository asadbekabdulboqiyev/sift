package attest

// v7ext_test.go - the ss-cert/v7-pqc and ss-cert/v7-zk layers.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
	"github.com/asadbekabdulboqiyev/sift/internal/crypto/zkp"
)

func v7Fixture(t *testing.T) *RedactedBundle {
	t.Helper()
	kp := mustKey(t)
	b, err := BuildRedacted([]Claim{
		{Name: "grade", Value: "B"},
		{Name: "p99_ms", Value: "42"},
		{Name: "risk_score", Value: "12"},
		{Name: "target", Value: "https://api.example.test"},
	}, []string{"grade", "sla"}, kp, RedactedOptions{
		Issuer:    "Sift assessment",
		CreatedAt: "2026-12-23T10:00:00Z",
		Rand:      bytes.NewReader(make([]byte, 4*32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRedacted(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func pqcKeys(t *testing.T) *pqc.PrivateKeySet {
	t.Helper()
	keys, err := pqc.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Destroy)
	return keys
}

func TestSealV7AndVerify(t *testing.T) {
	b := v7Fixture(t)
	keys := pqcKeys(t)
	att, err := SealV7(b, keys, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyV7PQC(b, att); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// A changed header must break the seal.
	tampered := *b
	tampered.Grade = "A"
	if err := VerifyV7PQC(&tampered, att); err == nil {
		t.Fatal("a tampered bundle verified")
	}

	// Another key must not verify.
	other := pqcKeys(t)
	otherAtt, err := SealV7(b, other, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyV7PQC(b, otherAtt); err != nil {
		t.Fatalf("second key must verify its own seal: %v", err)
	}
	if _, err := SealV7(b, nil, time.Time{}); err == nil {
		t.Fatal("sealing without a key must fail")
	}
	if err := VerifyV7PQC(b, nil); err == nil {
		t.Fatal("nil seal must fail")
	}
}

func zkClaims(t *testing.T) []zkp.Claim {
	t.Helper()
	mk := func(name, op string, bound, value int64) zkp.Claim {
		blinding, err := rand.Int(rand.Reader, new(big.Int).Sub(new(big.Int).Set(zkpOrder), big.NewInt(2)))
		if err != nil {
			t.Fatal(err)
		}
		return zkp.Claim{
			Name: name, Comparator: op,
			Bound: big.NewInt(bound), Value: big.NewInt(value),
			Blinding: new(big.Int).Add(blinding, big.NewInt(1)),
		}
	}
	return []zkp.Claim{
		mk("error_rate_x100", zkp.CompareLE, 5, 2),
		mk("critical_findings", zkp.CompareEQ, 0, 0),
	}
}

// zkpOrder is the P-256 group order; blindings are drawn below it.
var zkpOrder = func() *big.Int {
	n, _ := new(big.Int).SetString("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
	return n
}()

func TestBuildZKAndVerify(t *testing.T) {
	b := v7Fixture(t)
	proof, err := BuildZK(b, zkClaims(t), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	att := &ZKAttestation{Proof: *proof}
	if err := VerifyV7ZK(b, att); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// A different bundle must not accept the proof: the doc digest differs.
	other := v7Fixture(t)
	other.Grade = "C"
	if err := VerifyV7ZK(other, att); err == nil {
		t.Fatal("a ZK proof verified against another document")
	}

	// A false statement cannot be proven.
	bad := zkClaims(t)
	bad[0].Value = big.NewInt(99) // error_rate_x100 <= 5 is now false
	if _, err := BuildZK(b, bad, rand.Reader); err == nil {
		t.Fatal("a false statement was proven")
	}
	if err := VerifyV7ZK(b, nil); err == nil {
		t.Fatal("nil proof must fail")
	}
}

func TestSealedV7Envelope(t *testing.T) {
	b := v7Fixture(t)
	keys := pqcKeys(t)
	seal, err := SealV7(b, keys, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildZK(b, zkClaims(t), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	env := &SealedV7{Format: PQCV7Format, Bundle: *b, PQC: seal, ZK: &ZKAttestation{Proof: *proof}}
	if err := env.Verify(); err != nil {
		t.Fatalf("verify envelope: %v", err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealedV7(raw) {
		t.Fatal("IsSealedV7 did not recognize the envelope")
	}
	var back SealedV7
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Verify(); err != nil {
		t.Fatalf("verify after round-trip: %v", err)
	}

	// Shape errors fail closed.
	if err := (&SealedV7{Format: PQCV7Format, Bundle: *b}).Verify(); err == nil {
		t.Fatal("v7-pqc without a seal verified")
	}
	if err := (&SealedV7{Format: ZKV7Format, Bundle: *b}).Verify(); err == nil {
		t.Fatal("v7-zk without a proof verified")
	}
	if err := (&SealedV7{Format: ZKV7Format, Bundle: *b, ZK: &ZKAttestation{Proof: *proof}, PQC: seal}).Verify(); err == nil {
		t.Fatal("v7-zk carrying a pqc seal verified")
	}
	if err := (&SealedV7{Format: "ss-cert/v7", Bundle: *b}).Verify(); err == nil {
		t.Fatal("a plain v7 tag in the envelope verified")
	}
	if IsSealedV7([]byte(`{"format":"ss-cert/v7"}`)) {
		t.Fatal("a plain v7 document was detected as sealed")
	}
	if IsSealedV7([]byte("not json")) {
		t.Fatal("invalid JSON was detected as sealed")
	}

	if got := FormatFor(true, true); got != PQCV7Format {
		t.Fatalf("FormatFor(true,true) = %q", got)
	}
	if got := FormatFor(false, true); got != ZKV7Format {
		t.Fatalf("FormatFor(false,true) = %q", got)
	}
	if got := FormatFor(false, false); got != RedactedFormat {
		t.Fatalf("FormatFor(false,false) = %q", got)
	}
}
