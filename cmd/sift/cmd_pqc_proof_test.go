package main

// cmd_pqc_proof_test.go - the CLI wiring of ss-cert/v7-pqc, ss-cert/v7-zk and
// the SBOM subcommand, driven in-process through the harness.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// claimsInput writes a claims document the redact adapter accepts.
func claimsInput(t *testing.T, claims []attest.Claim) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"claims": claims})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "claims.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readSealed(t *testing.T, path string) *attest.SealedV7 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env attest.SealedV7
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	return &env
}

func TestCertificateRedactSealedPQC(t *testing.T) {
	scanCLIHome(t)
	in := claimsInput(t, []attest.Claim{
		{Name: "grade", Value: "B"},
		{Name: "risk_score", Value: "12"},
		{Name: "sla:critical", Value: "0"},
	})
	out := filepath.Join(t.TempDir(), "proof.json")

	res := runCLIInProcess(t, "certificate", "redact", "--in", in, "--out", out, "--pqc")
	if res.code != 0 {
		t.Fatalf("exit %d, stderr: %s", res.code, res.stderr)
	}
	env := readSealed(t, out)
	if env.Format != attest.PQCV7Format || env.PQC == nil {
		t.Fatalf("format=%q pqc=%v", env.Format, env.PQC)
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("the sealed proof does not verify: %v", err)
	}

	// The same document through the verify route.
	res = runCLIInProcess(t, "certificate", out, "--allow-unpinned")
	if res.code != 0 {
		t.Fatalf("verify exit %d, stderr: %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, attest.PQCV7Format) || !strings.Contains(res.stdout, "pqc:") {
		t.Fatalf("verify output does not mention the PQC layer: %s", res.stdout)
	}

	// A tampered bundle must be refused by the CLI as well.
	env.Bundle.Grade = "A"
	raw, _ := json.Marshal(env)
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCLIInProcess(t, "certificate", out, "--allow-unpinned")
	if res.code == 0 {
		t.Fatal("a tampered sealed proof verified")
	}
}

func TestCertificateRedactSealedZK(t *testing.T) {
	scanCLIHome(t)
	in := claimsInput(t, []attest.Claim{
		{Name: "grade", Value: "B"},
		{Name: "risk_score", Value: "12"},
		{Name: "sla:critical", Value: "0"},
	})
	out := filepath.Join(t.TempDir(), "proof-zk.json")

	res := runCLIInProcess(t, "certificate", "redact", "--in", in, "--out", out,
		"--zk-redact", "risk_score=lt:40,sla:critical=le:0")
	if res.code != 0 {
		t.Fatalf("exit %d, stderr: %s", res.code, res.stderr)
	}
	env := readSealed(t, out)
	if env.Format != attest.ZKV7Format || env.ZK == nil || env.PQC != nil {
		t.Fatalf("format=%q zk=%v pqc=%v", env.Format, env.ZK, env.PQC)
	}
	if got := len(env.ZK.Proof.Statement.Claims); got != 2 {
		t.Fatalf("zk claims = %d, want 2", got)
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("the ZK proof does not verify: %v", err)
	}
	// The values must not travel in the ZK section.
	zkRaw, err := json.Marshal(env.ZK)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(zkRaw), `"value"`) || strings.Contains(string(zkRaw), `"blinding"`) {
		t.Fatal("the ZK document leaks a secret value or blinding")
	}

	res = runCLIInProcess(t, "certificate", out, "--allow-unpinned")
	if res.code != 0 {
		t.Fatalf("verify exit %d, stderr: %s", res.code, res.stderr)
	}

	// A bound the value violates cannot be proven: the producer refuses.
	res = runCLIInProcess(t, "certificate", "redact", "--in", in, "--out", filepath.Join(t.TempDir(), "bad.json"),
		"--zk-redact", "risk_score=lt:5")
	if res.code == 0 {
		t.Fatal("a false ZK statement was accepted")
	}
}

func TestRunSealedProof(t *testing.T) {
	scanCLIHome(t)
	keyPath := filepath.Join(t.TempDir(), "run-key.pem")
	o := &runOptions{bundleKey: keyPath}
	r := &report.Report{
		Name: "demo", BaseURL: "https://api.example.test", LoadProfile: "steady",
		TotalRequests: 1000, TotalErrors: 2, ErrorRatePct: 0.2, RPS: 250.5,
		Overall: report.StepReport{
			P50: 5 * time.Millisecond, P95: 20 * time.Millisecond, P99: 42 * time.Millisecond,
		},
		SLA: []report.SLAResult{{Metric: "p99_ms", Target: "200", Actual: "42", Pass: true}},
	}
	jsonPath := filepath.Join(t.TempDir(), "run-report.json")
	if err := emitRunSealedProof(o, r, jsonPath); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(filepath.Dir(jsonPath), "run-report.sealed.json")
	env := readSealed(t, sealed)
	if env.Format != attest.PQCV7Format || env.PQC == nil {
		t.Fatalf("format=%q pqc=%v", env.Format, env.PQC)
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("the run proof does not verify: %v", err)
	}
	var grade string
	for _, d := range env.Bundle.Disclosed {
		if d.Name == "grade" {
			grade = d.Value
		}
	}
	if grade != "PASS" {
		t.Fatalf("disclosed grade = %q, want PASS", grade)
	}
}

func TestSBOMCLI(t *testing.T) {
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte("module example.test/cli\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gosum := "github.com/acme/alpha v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	if err := os.WriteFile(filepath.Join(project, "go.sum"), []byte(gosum), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "sbom.json")

	res := runCLIInProcess(t, "sbom", "--path", project, "--out", out, "--pqc")
	if res.code != 0 {
		t.Fatalf("exit %d, stderr: %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "CycloneDX 1.5 SBOM written") || !strings.Contains(res.stdout, "PQC attestation written") {
		t.Fatalf("unexpected output: %s", res.stdout)
	}
	att := out + ".attestation.json"
	if _, err := os.Stat(att); err != nil {
		t.Fatal(err)
	}

	res = runCLIInProcess(t, "sbom", "--verify", out, "--attestation", att)
	if res.code != 0 {
		t.Fatalf("verify exit %d, stderr: %s", res.code, res.stderr)
	}

	// One-byte edit: the digest must refuse it.
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["version"] = 2
	tampered, _ := json.Marshal(doc)
	if err := os.WriteFile(out, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLIInProcess(t, "sbom", "--verify", out, "--attestation", att)
	if res.code == 0 {
		t.Fatal("a tampered SBOM verified")
	}
}
