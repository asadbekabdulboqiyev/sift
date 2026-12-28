package main

// cmd_issuer_test.go - the issuer statement display and anchoring.
//
// issuerShow is the operator's window into a statement chain, and
// anchorStatement is the only path that turns an issuer statement into a
// transparency-log proof. The anchor round-trip is verified with the log's own
// key, not just checked for a non-nil bundle.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

func signedIssuerStatement(t *testing.T, label string, seq int64) (issuer.Statement, *attest.Keypair) {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	s, err := issuer.Sign(kp, issuer.Statement{
		Issuer:   label,
		Sequence: seq,
		Keys:     []issuer.Key{{Key: hexString(kp.Public), Status: issuer.StatusActive}},
	})
	if err != nil {
		t.Fatalf("issuer.Sign: %v", err)
	}
	return s, kp
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func writeStatementFile(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "issuer.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestIssuerShowSingleStatement(t *testing.T) {
	s, _ := signedIssuerStatement(t, "Test CA", 0)
	path := writeStatementFile(t, s)

	res := runCommandFn(t, func() { issuerShow([]string{"--statement", path}) }, "issuer", "show")
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr: %s)", res.code, res.stderr)
	}
	for _, want := range []string{"Issuer:   Test CA", "Sequence: 0", "Digest:", "Signer:", "active"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("stdout misses %q:\n%s", want, res.stdout)
		}
	}
	if strings.Contains(res.stdout, "Previous:") {
		t.Error("sequence 0 has no previous statement")
	}
}

// A chain file shows its LAST statement (the current head).
func TestIssuerShowChainShowsTheHead(t *testing.T) {
	first, _ := signedIssuerStatement(t, "Root", 0)
	second, _ := signedIssuerStatement(t, "Rotated CA", 1)
	second.PreviousHash = first.Digest()
	path := writeStatementFile(t, []issuer.Statement{first, second})

	res := runCommandFn(t, func() { issuerShow([]string{"--statement", path}) }, "issuer", "show")
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr: %s)", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "Issuer:   Rotated CA") {
		t.Errorf("the head statement is not shown:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "Previous:") {
		t.Error("a sequence-1 statement prints its previous hash")
	}
}

func TestIssuerShowErrors(t *testing.T) {
	t.Run("missing flag", func(t *testing.T) {
		res := runCommandFn(t, func() { issuerShow(nil) }, "issuer", "show")
		if res.code != 1 || !strings.Contains(res.stderr, "--statement is required") {
			t.Fatalf("exit = %d stderr = %q", res.code, res.stderr)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		res := runCommandFn(t, func() {
			issuerShow([]string{"--statement", filepath.Join(t.TempDir(), "nope.json")})
		}, "issuer", "show")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
	})
	t.Run("empty chain", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "empty.json")
		if err := os.WriteFile(path, []byte("[]"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runCommandFn(t, func() { issuerShow([]string{"--statement", path}) }, "issuer", "show")
		if res.code != 1 || !strings.Contains(res.stderr, "no statement") {
			t.Fatalf("exit = %d stderr = %q", res.code, res.stderr)
		}
	})
}

// The anchored proof must actually verify against the log's own key.
func TestAnchorStatementRoundTrip(t *testing.T) {
	s, _ := signedIssuerStatement(t, "Anchored CA", 0)
	tr := transparency.Config{Enabled: true, LogDir: t.TempDir()}

	var proof issuer.Proof
	res := runCommandFn(t, func() { proof = anchorStatement(s, tr) }, "issuer")
	if res.code != 0 {
		t.Fatalf("exit = %d (stderr: %s)", res.code, res.stderr)
	}
	if proof.Bundle == nil {
		t.Fatal("an enabled log must attach a bundle")
	}
	log, err := tr.Open()
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	if err := proof.Verify(log.PublicKey(), nil); err != nil {
		t.Fatalf("the anchored proof does not verify: %v", err)
	}

	// A tampered statement must not verify against the same bundle.
	tampered := proof
	tampered.Statement.Issuer = "Evil CA"
	re := runCommandFn(t, func() {
		if err := tampered.Verify(log.PublicKey(), nil); err == nil {
			t.Error("a tampered statement verified")
		}
	}, "issuer")
	if re.code != 0 {
		t.Fatalf("unexpected exit %d", re.code)
	}
}

// With anchoring disabled the proof carries only the statement.
func TestAnchorStatementDisabled(t *testing.T) {
	s, _ := signedIssuerStatement(t, "Off CA", 0)
	var proof issuer.Proof
	res := runCommandFn(t, func() { proof = anchorStatement(s, transparency.Config{}) }, "issuer")
	if res.code != 0 {
		t.Fatalf("exit = %d", res.code)
	}
	if proof.Bundle != nil {
		t.Error("a disabled log must not attach a bundle")
	}
	if proof.Statement.Issuer != "Off CA" {
		t.Error("the statement is carried")
	}
}
