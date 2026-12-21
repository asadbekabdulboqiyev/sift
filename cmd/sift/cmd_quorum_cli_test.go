package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/license"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
)

// quorumCLIFixture is an isolated Sift home with a 2-of-2 officer registry.
type quorumCLIFixture struct {
	home     string
	aliceKey string
	bobKey   string
	alice    *attest.Keypair
	bob      *attest.Keypair
}

// setupQuorumCLI installs the fixture for one test.
func setupQuorumCLI(t *testing.T) quorumCLIFixture {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_QUORUM_DIR", filepath.Join(home, "quorum"))
	t.Setenv("SIFT_QUORUM_OFFICERS", filepath.Join(home, "officers.json"))
	t.Setenv("SIFT_TENANT", "bank-a")

	alice, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	aliceKey := filepath.Join(home, "alice.pem")
	bobKey := filepath.Join(home, "bob.pem")
	if err := attest.SaveKeypairPEM(alice, aliceKey); err != nil {
		t.Fatal(err)
	}
	if err := attest.SaveKeypairPEM(bob, bobKey); err != nil {
		t.Fatal(err)
	}
	cfg := quorum.OfficersConfig{Threshold: 2, Officers: []quorum.Officer{
		{ID: "alice", PublicKey: hex.EncodeToString(alice.Public)},
		{ID: "bob", PublicKey: hex.EncodeToString(bob.Public)},
	}}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(home, "officers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// quorum is an Enterprise command: unlock it for the test.
	installEnterpriseLicense(t, license.FeatureQuorum)
	return quorumCLIFixture{home: home, aliceKey: aliceKey, bobKey: bobKey, alice: alice, bob: bob}
}

func TestQuorumCLIRequestApproveStatus(t *testing.T) {
	f := setupQuorumCLI(t)

	res := runCLIInProcess(t, "quorum", "request", "--action", quorum.ActionProductionPentest,
		"--target", "https://API.Example.com/checkout", "--json")
	if res.code != 0 {
		t.Fatalf("request: code %d stderr=%s", res.code, res.stderr)
	}
	var req quorum.Request
	if err := json.Unmarshal([]byte(res.stdout), &req); err != nil {
		t.Fatalf("parse request output: %v (%s)", err, res.stdout)
	}
	// The approval covers scheme://host, lowercased, without the path.
	if req.Resource != "https://api.example.com" {
		t.Fatalf("resource = %q", req.Resource)
	}
	if req.TenantID != "bank-a" || req.Threshold != 2 {
		t.Fatalf("request = tenant %q threshold %d", req.TenantID, req.Threshold)
	}

	for _, a := range []struct{ officer, key string }{{"alice", f.aliceKey}, {"bob", f.bobKey}} {
		res = runCLIInProcess(t, "quorum", "approve", "--id", req.ID, "--officer", a.officer, "--key", a.key, "--json")
		if res.code != 0 {
			t.Fatalf("approve %s: code %d stderr=%s", a.officer, res.code, res.stderr)
		}
	}
	// A third approval from a duplicate officer fails.
	res = runCLIInProcess(t, "quorum", "approve", "--id", req.ID, "--officer", "alice", "--key", f.aliceKey)
	if res.code == 0 {
		t.Fatal("duplicate approval succeeded")
	}

	res = runCLIInProcess(t, "quorum", "status", "--id", req.ID, "--json")
	if res.code != 0 {
		t.Fatalf("status: code %d stderr=%s", res.code, res.stderr)
	}
	var status quorum.Request
	if err := json.Unmarshal([]byte(res.stdout), &status); err != nil {
		t.Fatal(err)
	}
	if status.State != quorum.StateApproved || len(status.Approvals) != 2 {
		t.Fatalf("status = %q with %d approvals", status.State, len(status.Approvals))
	}
}

func TestQuorumCLIRequiresRegistry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_QUORUM_DIR", filepath.Join(home, "quorum"))
	t.Setenv("SIFT_QUORUM_OFFICERS", filepath.Join(home, "missing.json"))
	res := runCLIInProcess(t, "quorum", "request", "--action", "x", "--resource", "y")
	if res.code == 0 {
		t.Fatal("request without an officer registry succeeded")
	}
}

// TestProductionRunRequiresQuorum proves the enforcement point: a run tagged
// production is refused without an approved M-of-N request, and proceeds once
// the threshold is met. Non-production runs are not gated.
func TestProductionRunRequiresQuorum(t *testing.T) {
	f := setupQuorumCLI(t)
	sc := &config.Scenario{BaseURL: "https://api.example.com"}

	res := driveCommand(t, "", func() {
		requireProductionQuorum(&runOptions{environment: "production", scenario: sc})
	}, "Sift")
	if res.code == 0 {
		t.Fatal("production run without an approval passed the gate")
	}

	res = driveCommand(t, "", func() {
		requireProductionQuorum(&runOptions{environment: "staging", scenario: sc})
	}, "Sift")
	if res.code != 0 {
		t.Fatalf("staging run gated: code %d stderr=%s", res.code, res.stderr)
	}

	// Collect 2-of-2 approvals for the target.
	svc, _, err := quorum.Open(filepath.Join(f.home, "quorum"), filepath.Join(f.home, "officers.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	req, err := svc.Request(ctx, "bank-a", quorum.ActionProductionPentest, "https://api.example.com", "ciso", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []struct {
		id string
		kp *attest.Keypair
	}{{"alice", f.alice}, {"bob", f.bob}} {
		if _, err := svc.Approve(ctx, "bank-a", req.ID, o.id, attest.KeypairSigner{KP: o.kp}); err != nil {
			t.Fatal(err)
		}
	}

	res = driveCommand(t, "", func() {
		requireProductionQuorum(&runOptions{environment: "production", scenario: sc})
	}, "Sift")
	if res.code != 0 {
		t.Fatalf("approved production run refused: code %d stderr=%s", res.code, res.stderr)
	}
}

// TestQuorumRecoveryCLI exercises the 2-of-3 break-glass split and recovery.
func TestQuorumRecoveryCLI(t *testing.T) {
	setupQuorumCLI(t)
	dir := t.TempDir()
	secret := []byte("master recovery key, 32 bytes!!")
	secretPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	sharesDir := filepath.Join(dir, "shares")
	res := runCLIInProcess(t, "quorum", "split-recovery", "--secret", secretPath, "--shares", "2", "--officers", "3", "--out", sharesDir)
	if res.code != 0 {
		t.Fatalf("split: code %d stderr=%s", res.code, res.stderr)
	}

	// Any two shares reconstruct the secret.
	out := filepath.Join(dir, "recovered.key")
	res = runCLIInProcess(t, "quorum", "recover",
		"--share", filepath.Join(sharesDir, "share-01-of-03.json"),
		"--share", filepath.Join(sharesDir, "share-03-of-03.json"),
		"--out", out)
	if res.code != 0 {
		t.Fatalf("recover: code %d stderr=%s", res.code, res.stderr)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("recovered %q, want %q (%v)", got, secret, err)
	}

	// One share is not enough.
	res = runCLIInProcess(t, "quorum", "recover", "--share", filepath.Join(sharesDir, "share-01-of-03.json"), "--print-hex")
	if res.code == 0 {
		t.Fatal("recovery with one share succeeded")
	}
	// Shares from a different split cannot be mixed.
	otherDir := filepath.Join(dir, "other")
	res = runCLIInProcess(t, "quorum", "split-recovery", "--secret", secretPath, "--shares", "3", "--officers", "5", "--out", otherDir)
	if res.code != 0 {
		t.Fatalf("second split: code %d stderr=%s", res.code, res.stderr)
	}
	res = runCLIInProcess(t, "quorum", "recover",
		"--share", filepath.Join(sharesDir, "share-01-of-03.json"),
		"--share", filepath.Join(otherDir, "share-02-of-05.json"),
		"--print-hex")
	if res.code == 0 {
		t.Fatal("recovery mixed shares from different splits")
	}
}

// TestISO8583CLI decodes a minimal 0200 message and fuzzes it.
func TestISO8583CLI(t *testing.T) {
	installEnterpriseLicense(t)
	// ASCII MTI 0200, primary bitmap with DE2, raw length prefix 0x10, PAN.
	wire := "3032303040000000000000001034313131313131313131313131313131"
	res := runCLIInProcess(t, "iso8583", "decode", "--hex", wire, "--json")
	if res.code != 0 {
		t.Fatalf("decode: code %d stderr=%s", res.code, res.stderr)
	}
	var out struct {
		MTI    string            `json:"mti"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("decode output: %v (%s)", err, res.stdout)
	}
	if out.MTI != "0200" || out.Fields["2"] == "" {
		t.Fatalf("decoded = %+v", out)
	}
	res = runCLIInProcess(t, "iso8583", "fuzz", "--hex", wire, "--iterations", "500")
	if res.code != 0 {
		t.Fatalf("fuzz: code %d stderr=%s", res.code, res.stderr)
	}
}
