package issuer

// battery_test.go - pins the statement parser and the proof surface: a
// printed statement round-trips, and a proof only claims "logged" when it
// carries an inclusion proof.

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// TestParseStatementRoundTripAndRejects: Parse accepts what Marshal wrote,
// byte for byte, and names its two failure modes.
func TestParseStatementRoundTripAndRejects(t *testing.T) {
	stmts, _ := chain(t)
	st := stmts[1]
	back, err := Parse(st.Marshal())
	if err != nil {
		t.Fatalf("Parse of a marshalled statement: %v", err)
	}
	if string(back.Marshal()) != string(st.Marshal()) {
		t.Errorf("round trip changed the statement:\n%s\n%s", back.Marshal(), st.Marshal())
	}

	if _, err := Parse([]byte(`{`)); err == nil || !strings.Contains(err.Error(), "parse statement") {
		t.Errorf("malformed JSON error = %v", err)
	}
	if _, err := Parse([]byte(`{"version":"issuer/v9"}`)); err == nil || !strings.Contains(err.Error(), "unsupported version") {
		t.Errorf("unknown-version error = %v", err)
	}
}

// TestProofVerifyAndLogged: Logged is exactly "a bundle is attached", and
// Verify refuses a statement whose signed content or signature was changed.
func TestProofVerifyAndLogged(t *testing.T) {
	stmts, _ := chain(t)
	p := Proof{Statement: stmts[0]}
	if p.Logged() {
		t.Error("a bundle-less proof claims to be logged")
	}
	if err := p.Verify(nil, nil); err != nil {
		t.Fatalf("a valid statement did not verify: %v", err)
	}

	tampered := p
	tampered.Statement.Keys = []Key{{Key: stmts[0].Keys[0].Key, Status: StatusCompromised}}
	if err := tampered.Verify(nil, nil); err == nil {
		t.Error("a tampered key list verified")
	}

	badSig := p
	badSig.Statement.Signature = strings.Repeat("00", ed25519.SignatureSize)
	if err := badSig.Verify(nil, nil); err == nil {
		t.Error("a bad signature verified")
	}
}
