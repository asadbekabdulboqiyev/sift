package revocation

// battery_test.go - pins the statement parser and the exact artifact binding
// a revocation statement makes: a statement for another kind, id or payload
// never matches.

import (
	"strings"
	"testing"
)

// TestParseStatementRoundTripAndRejects: ParseStatement accepts what Marshal
// wrote and refuses malformed JSON or an unknown version.
func TestParseStatementRoundTripAndRejects(t *testing.T) {
	artifact := []byte("payload")
	st := Statement{
		Version:        Version,
		ArtifactKind:   "certificate",
		ArtifactID:     "ss-cert-1",
		ArtifactSHA256: Digest(artifact),
		RevokedAt:      "2026-01-01T00:00:00Z",
	}
	back, err := ParseStatement(st.Marshal())
	if err != nil {
		t.Fatalf("ParseStatement: %v", err)
	}
	if string(back.Marshal()) != string(st.Marshal()) {
		t.Errorf("round trip changed the statement")
	}

	if _, err := ParseStatement([]byte(`{`)); err == nil || !strings.Contains(err.Error(), "parse statement") {
		t.Errorf("malformed JSON error = %v", err)
	}
	if _, err := ParseStatement([]byte(`{"version":"nope"}`)); err == nil || !strings.Contains(err.Error(), "unsupported version") {
		t.Errorf("unknown-version error = %v", err)
	}
}

// TestStatementMatchesBindsArtifactExactly: kind, id and payload hash are all
// part of the match; a one-byte change in the artifact is a mismatch.
func TestStatementMatchesBindsArtifactExactly(t *testing.T) {
	artifact := []byte("payload")
	st := Statement{
		Version:        Version,
		ArtifactKind:   "certificate",
		ArtifactID:     "ss-cert-1",
		ArtifactSHA256: Digest(artifact),
	}
	if err := st.Matches("certificate", "ss-cert-1", artifact); err != nil {
		t.Fatalf("an exact match was refused: %v", err)
	}
	if err := st.Matches("audit360", "ss-cert-1", artifact); err == nil {
		t.Error("a statement matched another artifact kind")
	}
	if err := st.Matches("certificate", "ss-cert-2", artifact); err == nil {
		t.Error("a statement matched another artifact id")
	}
	if err := st.Matches("certificate", "ss-cert-1", []byte("payloaD")); err == nil {
		t.Error("a statement matched a modified payload")
	}

	unsigned := st
	unsigned.Version = "nope"
	if err := unsigned.Matches("certificate", "ss-cert-1", artifact); err == nil {
		t.Error("a statement with an unknown version matched")
	}
}
