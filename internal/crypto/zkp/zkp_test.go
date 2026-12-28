package zkp

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"testing"
)

func TestSetupValid(t *testing.T) {
	if err := Setup().Validate(); err != nil {
		t.Fatalf("Setup().Validate(): %v", err)
	}
}

func TestKnowledgeRoundTrip(t *testing.T) {
	digest := bytes.Repeat([]byte{7}, 32)
	v, r := big.NewInt(42), big.NewInt(99)
	c := Commit(v, r)
	proof, err := ProveKnowledge(digest, c, v, r, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKnowledge(digest, c, proof); err != nil {
		t.Fatal(err)
	}
	if err := VerifyKnowledge(digest, Commit(big.NewInt(43), r), proof); err == nil {
		t.Fatal("a proof verified against the wrong commitment")
	}
	if err := VerifyKnowledge(bytes.Repeat([]byte{8}, 32), c, proof); err == nil {
		t.Fatal("a proof verified against the wrong document digest")
	}
	bad := *proof
	bad.SValue = "00"
	if err := VerifyKnowledge(digest, c, &bad); err == nil {
		t.Fatal("a tampered response verified")
	}
}

func TestRangeProofHonest(t *testing.T) {
	digest := bytes.Repeat([]byte{9}, 32)
	cases := []struct{ value, bound int64 }{
		{0, 1}, {0, 10}, {9, 10}, {5, 100}, {99, 100}, {1 << 20, 1 << 21},
	}
	for _, tc := range cases {
		v, bound := big.NewInt(tc.value), big.NewInt(tc.bound)
		r := big.NewInt(tc.value + 7)
		c := Commit(v, r)
		proof, err := ProveLessThan(digest, c, bound, v, r, rand.Reader)
		if err != nil {
			t.Fatalf("value %d bound %d: %v", tc.value, tc.bound, err)
		}
		if err := VerifyLessThan(digest, c, bound, proof); err != nil {
			t.Fatalf("value %d bound %d: verify: %v", tc.value, tc.bound, err)
		}
	}
}

func TestRangeProofRefusesOutOfRange(t *testing.T) {
	digest := bytes.Repeat([]byte{1}, 32)
	bound := big.NewInt(10)
	c := Commit(big.NewInt(10), big.NewInt(1))
	if _, err := ProveLessThan(digest, c, bound, big.NewInt(10), big.NewInt(1), rand.Reader); err == nil {
		t.Fatal("value == bound must be refused")
	}
	if _, err := ProveLessThan(digest, c, bound, big.NewInt(-1), big.NewInt(1), rand.Reader); err == nil {
		t.Fatal("negative values must be refused")
	}
	if _, err := ProveLessThan(digest, c, big.NewInt(0), big.NewInt(0), big.NewInt(1), rand.Reader); err == nil {
		t.Fatal("a zero bound must be refused")
	}
}

func TestRangeProofTamper(t *testing.T) {
	digest := bytes.Repeat([]byte{5}, 32)
	v, bound := big.NewInt(7), big.NewInt(100)
	r := big.NewInt(3)
	c := Commit(v, r)
	proof, err := ProveLessThan(digest, c, bound, v, r, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLessThan(digest, c, big.NewInt(8), proof); err == nil {
		t.Fatal("a proof for bound 100 verified for bound 8")
	}
	if err := VerifyLessThan(bytes.Repeat([]byte{6}, 32), c, bound, proof); err == nil {
		t.Fatal("a proof verified under another digest")
	}
	if err := VerifyLessThan(digest, Commit(big.NewInt(8), r), bound, proof); err == nil {
		t.Fatal("a proof verified for another commitment")
	}
	tampered := *proof
	tampered.Bits = append([]Point(nil), proof.Bits...)
	tampered.Bits[1] = Commit(big.NewInt(1), big.NewInt(1))
	if err := VerifyLessThan(digest, c, bound, &tampered); err == nil {
		t.Fatal("a swapped bit commitment verified")
	}
	badBit := *proof
	badBit.BitProofs = append([]BitProof(nil), proof.BitProofs...)
	badBit.BitProofs[0].S0 = "01"
	if err := VerifyLessThan(digest, c, bound, &badBit); err == nil {
		t.Fatal("a tampered OR-proof verified")
	}
}

func TestRedactedStatement(t *testing.T) {
	digest := bytes.Repeat([]byte{3}, 32)
	st := Statement{DocDigest: digest, Claims: []Claim{
		{Name: "error_rate", Comparator: CompareLT, Bound: big.NewInt(1000), Value: big.NewInt(12), Blinding: big.NewInt(11)},
		{Name: "p99_ms", Comparator: CompareLT, Bound: big.NewInt(50), Value: big.NewInt(31), Blinding: big.NewInt(22)},
		{Name: "critical_findings", Comparator: CompareEQ, Bound: big.NewInt(0), Value: big.NewInt(0), Blinding: big.NewInt(33)},
	}}
	rp, err := ProveRedacted(st, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRedacted(rp); err != nil {
		t.Fatalf("verify: %v", err)
	}

	raw, err := json.Marshal(rp)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"value"`)) || bytes.Contains(raw, []byte(`"blinding"`)) {
		t.Fatalf("the public artifact leaks secret fields: %s", raw[:200])
	}
	var back RedactedProof
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRedacted(&back); err != nil {
		t.Fatalf("JSON round trip: %v", err)
	}

	edited := back
	edited.Statement.Claims = append([]PublicClaim(nil), back.Statement.Claims...)
	edited.Statement.Claims[0].Bound = big.NewInt(1)
	if err := VerifyRedacted(&edited); err == nil {
		t.Fatal("an edited bound verified")
	}
	truncated := back
	truncated.Statement.Claims = back.Statement.Claims[:2]
	if err := VerifyRedacted(&truncated); err == nil {
		t.Fatal("a truncated statement verified")
	}
	if err := VerifyRedacted(nil); err == nil {
		t.Fatal("nil proof verified")
	}
}

func TestStatementRejectsBadInput(t *testing.T) {
	if _, _, err := ProveStatement(Statement{}, rand.Reader); err == nil {
		t.Fatal("an empty statement must be refused")
	}
	st := Statement{DocDigest: []byte{1}, Claims: []Claim{{Name: "x", Comparator: "lt"}}}
	if _, _, err := ProveStatement(st, rand.Reader); err == nil {
		t.Fatal("a claim without value/bound/blinding must be refused")
	}
	bad := Statement{DocDigest: []byte{1}, Claims: []Claim{{Name: "x", Comparator: "??", Bound: big.NewInt(1), Value: big.NewInt(0), Blinding: big.NewInt(1)}}}
	if _, _, err := ProveStatement(bad, rand.Reader); err == nil {
		t.Fatal("an unknown comparator must be refused")
	}
}
