package main

// cmd_issuer_battery_test.go - drives the issuer CLI end to end in-process:
// init, rotate (including its refusals) and verify (including the pinned-key
// and tampered-statement verdicts), plus the three chain file forms.

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

func issuerTestKey(t *testing.T, dir, name string) (string, *attest.Keypair) {
	t.Helper()
	path := filepath.Join(dir, name)
	kp, _, err := attest.LoadOrCreateKeypairPEM(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, kp
}

func readChain(t *testing.T, path string) []issuer.Statement {
	t.Helper()
	chain, err := readStatementChain(path)
	if err != nil {
		t.Fatalf("readStatementChain(%s): %v", path, err)
	}
	return chain
}

// TestIssuerCLIInitWritesAnActiveStatement: init signs a sequence-0 statement
// that lists exactly the key it was given, as active.
func TestIssuerCLIInitWritesAnActiveStatement(t *testing.T) {
	dir := t.TempDir()
	keyPath, kp := issuerTestKey(t, dir, "issuer.pem")
	out := filepath.Join(dir, "issuer.json")

	res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", keyPath, "--label", "TechCorp", "--out", out)
	if res.code != 0 {
		t.Fatalf("init exit = %d, stderr = %s", res.code, res.stderr)
	}
	chain := readChain(t, out)
	if len(chain) != 1 {
		t.Fatalf("got %d statements, want 1", len(chain))
	}
	s := chain[0]
	if s.Sequence != 0 || s.Issuer != "TechCorp" {
		t.Errorf("statement = sequence %d, issuer %q", s.Sequence, s.Issuer)
	}
	if len(s.Keys) != 1 || s.Keys[0].Status != issuer.StatusActive || s.Keys[0].Key != hex.EncodeToString(kp.Public) {
		t.Errorf("keys = %+v", s.Keys)
	}
	if err := s.Validate(); err != nil {
		t.Errorf("the written statement does not validate: %v", err)
	}
}

// TestIssuerCLIInitRequiresAKey: a missing key is a usage error, not a
// statement signed by an ephemeral key.
func TestIssuerCLIInitRequiresAKey(t *testing.T) {
	res := runCommandFn(t, cmdIssuer, "issuer", "init")
	if res.code == 0 {
		t.Fatal("issuer init without --key succeeded")
	}
	if !strings.Contains(res.stderr, "--key is required") {
		t.Errorf("stderr = %q", res.stderr)
	}
}

// TestIssuerCLIRotateExtendsTheChain: each rotation appends a statement that
// supersedes the signer, activates the new key, chains to the previous digest
// and keeps the whole file verifiable.
func TestIssuerCLIRotateExtendsTheChain(t *testing.T) {
	dir := t.TempDir()
	key1, kp1 := issuerTestKey(t, dir, "k1.pem")
	key2, kp2 := issuerTestKey(t, dir, "k2.pem")
	key3, _ := issuerTestKey(t, dir, "k3.pem")
	stmt := filepath.Join(dir, "issuer.json")

	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", key1, "--out", stmt); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}
	if res := runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", key1, "--new-key", key2); res.code != 0 {
		t.Fatalf("rotate: %d %s", res.code, res.stderr)
	}
	chain := readChain(t, stmt)
	if len(chain) != 2 {
		t.Fatalf("chain length = %d, want 2", len(chain))
	}
	if err := issuer.VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	last := chain[1]
	if last.Sequence != 1 || last.PreviousHash != chain[0].Digest() {
		t.Errorf("rotation did not chain: sequence %d, previous %q", last.Sequence, last.PreviousHash)
	}
	if k, _ := last.Status(hex.EncodeToString(kp1.Public)); k.Status != issuer.StatusSuperseded {
		t.Errorf("old key status = %q", k.Status)
	}
	if k, _ := last.Status(hex.EncodeToString(kp2.Public)); k.Status != issuer.StatusActive {
		t.Errorf("new key status = %q", k.Status)
	}

	if res := runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", key2, "--new-key", key3); res.code != 0 {
		t.Fatalf("second rotate: %d %s", res.code, res.stderr)
	}
	if chain := readChain(t, stmt); len(chain) != 3 {
		t.Errorf("chain length after the second rotation = %d, want 3", len(chain))
	}
}

// TestIssuerCLIRotateRefusesAnInactiveSigner: a key that is not active in the
// current statement cannot sign the next one.
func TestIssuerCLIRotateRefusesAnInactiveSigner(t *testing.T) {
	dir := t.TempDir()
	key1, _ := issuerTestKey(t, dir, "k1.pem")
	key2, _ := issuerTestKey(t, dir, "k2.pem")
	unrelated, _ := issuerTestKey(t, dir, "unrelated.pem")
	stmt := filepath.Join(dir, "issuer.json")

	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", key1, "--out", stmt); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}
	res := runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", unrelated, "--new-key", key2)
	if res.code == 0 {
		t.Fatal("rotate signed by an unrelated key succeeded")
	}
	if !strings.Contains(res.stderr, "not active") {
		t.Errorf("stderr = %q", res.stderr)
	}

	// Already-listed keys are refused too.
	res = runCommandFn(t, cmdIssuer, "issuer", "rotate", "--statement", stmt, "--key", key1, "--new-key", key1)
	if res.code == 0 || !strings.Contains(res.stderr, "already listed") {
		t.Errorf("re-listing the same key = %d, %q", res.code, res.stderr)
	}
}

// TestIssuerCLIVerifyVerdicts: a valid chain is valid:true in JSON, a wrong pin
// is INVALID with the pinned-key reason, and the right pin passes.
func TestIssuerCLIVerifyVerdicts(t *testing.T) {
	dir := t.TempDir()
	keyPath, kp := issuerTestKey(t, dir, "issuer.pem")
	stmt := filepath.Join(dir, "issuer.json")
	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", keyPath, "--out", stmt); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}

	decode := func(t *testing.T, stdout string) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("verdict is not JSON: %v (%q)", err, stdout)
		}
		return out
	}

	res := runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", stmt, "--json")
	if res.code != 0 {
		t.Fatalf("verify exit = %d, stderr = %s", res.code, res.stderr)
	}
	if out := decode(t, res.stdout); out["valid"] != true || out["chain_length"] != float64(1) || out["sequence"] != float64(0) {
		t.Errorf("valid verdict = %v", out)
	}

	wrongPin := filepath.Join(dir, "wrong.pin")
	if err := os.WriteFile(wrongPin, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", stmt, "--key", wrongPin, "--json")
	if res.code != 1 {
		t.Fatalf("wrong pin exit = %d, want 1", res.code)
	}
	if out := decode(t, res.stdout); out["valid"] != false || !strings.Contains(out["error"].(string), "pinned key") {
		t.Errorf("wrong-pin verdict = %v", out)
	}

	rightPin := filepath.Join(dir, "right.pin")
	if err := os.WriteFile(rightPin, []byte(hex.EncodeToString(kp.Public)), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", stmt, "--key", rightPin)
	if res.code != 0 || !strings.Contains(res.stdout, "VALID") {
		t.Errorf("right pin = %d, %q", res.code, res.stdout)
	}
}

// TestIssuerCLIVerifyRejectsATamperedStatement: editing a signed status makes
// the chain invalid and the verdict says so.
func TestIssuerCLIVerifyRejectsATamperedStatement(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := issuerTestKey(t, dir, "issuer.pem")
	stmt := filepath.Join(dir, "issuer.json")
	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", keyPath, "--out", stmt); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}
	chain := readChain(t, stmt)
	chain[0].Keys[0].Status = issuer.StatusCompromised
	raw, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tampered, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res := runCommandFn(t, cmdIssuer, "issuer", "verify", "--statement", tampered, "--json")
	if res.code != 1 {
		t.Fatalf("tampered verify exit = %d, want 1", res.code)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("verdict is not JSON: %v", err)
	}
	if out["valid"] != false || out["error"] == nil {
		t.Errorf("tampered verdict = %v", out)
	}
}

// TestReadStatementChainAcceptsThreeForms: one statement, a JSON array and
// JSONL all load; garbage is an error.
func TestReadStatementChainAcceptsThreeForms(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := issuerTestKey(t, dir, "issuer.pem")
	stmts := filepath.Join(dir, "issuer.json")
	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", keyPath, "--out", stmts); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}
	s := readChain(t, stmts)[0]

	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	single, _ := json.MarshalIndent(s, "", "  ")
	array, _ := json.Marshal([]issuer.Statement{s, s})
	jsonl := append(append(s.Marshal(), '\n'), append(s.Marshal(), '\n')...)

	cases := map[string]int{
		write("single.json", single): 1,
		write("array.json", array):   2,
		write("chain.jsonl", jsonl):  2,
	}
	for path, want := range cases {
		if got := len(readChain(t, path)); got != want {
			t.Errorf("%s: %d statements, want %d", filepath.Base(path), got, want)
		}
	}

	if _, err := readStatementChain(write("garbage.json", []byte("not a statement"))); err == nil {
		t.Error("garbage was accepted as a chain")
	}
}

// TestIssuerCLIShowPrintsTheKeySet: show is the human view of the last
// statement, and it requires --statement.
func TestIssuerCLIShowPrintsTheKeySet(t *testing.T) {
	dir := t.TempDir()
	keyPath, kp := issuerTestKey(t, dir, "issuer.pem")
	stmt := filepath.Join(dir, "issuer.json")
	if res := runCommandFn(t, cmdIssuer, "issuer", "init", "--key", keyPath, "--label", "TechCorp", "--out", stmt); res.code != 0 {
		t.Fatalf("init: %d %s", res.code, res.stderr)
	}

	res := runCommandFn(t, cmdIssuer, "issuer", "show", "--statement", stmt)
	if res.code != 0 {
		t.Fatalf("show exit = %d, stderr = %s", res.code, res.stderr)
	}
	for _, want := range []string{"Issuer:   TechCorp", "Sequence: 0", hex.EncodeToString(kp.Public)[:16], string(issuer.StatusActive)} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("show output is missing %q:\n%s", want, res.stdout)
		}
	}

	res = runCommandFn(t, cmdIssuer, "issuer", "show")
	if res.code == 0 || !strings.Contains(res.stderr, "--statement is required") {
		t.Errorf("show without --statement = %d, %q", res.code, res.stderr)
	}
}

// TestParseFlagsAcceptsFlagsOnEitherSideOfPositionals: Go's flag package stops
// at the first positional; parseFlags must keep parsing the rest.
func TestParseFlagsAcceptsFlagsOnEitherSideOfPositionals(t *testing.T) {
	var got []string
	var jsonFlag bool
	var out string
	res := runCommandFn(t, func() {
		fs := flag.NewFlagSet("issuer init", flag.ContinueOnError)
		fs.BoolVar(&jsonFlag, "json", false, "")
		fs.StringVar(&out, "out", "", "")
		got = parseFlags(fs, []string{"--json", "pos1", "--out", "x", "pos2"})
	}, "issuer", "init")
	if res.code != 0 {
		t.Fatalf("parseFlags exited %d: %s", res.code, res.stderr)
	}
	if strings.Join(got, ",") != "pos1,pos2" {
		t.Errorf("positionals = %v", got)
	}
	if !jsonFlag || out != "x" {
		t.Errorf("flags after a positional were not parsed: json=%v out=%q", jsonFlag, out)
	}
}
