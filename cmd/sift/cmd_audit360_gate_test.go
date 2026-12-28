package main

// cmd_audit360_gate_test.go - the audit360 quality gate: the pure risk
// ranking, the pass/fail verdicts, the JSON shape and the exit codes.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
)

func TestRiskRank(t *testing.T) {
	cases := map[string]int{
		"low":          1,
		"LOW":          1,
		" low risk ":   1,
		"moderate":     2,
		"medium":       2,
		"high":         3,
		"High Risk":    3,
		"critical":     4,
		"":             0,
		"unknown":      0,
		"lowish":       0,
		"moderate-ish": 0,
	}
	for in, want := range cases {
		if got := riskRank(in); got != want {
			t.Errorf("riskRank(%q) = %d, want %d", in, got, want)
		}
	}
}

// sealedGateReport writes a sealed report (risk "high", score 82) and returns
// its path plus the signing key.
func sealedGateReport(t *testing.T) (string, *attest.Keypair) {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	rep := &audit360.Audit360Report{
		TargetURL:       "https://example.test/app",
		Timestamp:       "2026-01-02T03:04:05Z",
		RiskLevel:       "high",
		ResilienceScore: 82,
		DurationMS:      1200,
	}
	if _, _, _, err := audit360.SealWithKey(rep, kp); err != nil {
		t.Fatalf("SealWithKey: %v", err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path, kp
}

func TestAudit360GatePassAndFail(t *testing.T) {
	path, kp := sealedGateReport(t)
	pubHex := hex.EncodeToString(kp.Public)

	t.Run("pass", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path}) }, "audit360", "gate")
		if res.code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", res.code, res.stderr)
		}
		if !strings.Contains(res.stdout, "PASS") {
			t.Errorf("stdout = %q, want PASS", res.stdout)
		}
	})

	t.Run("pass with the pinned key", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--key", pubHex}) }, "audit360", "gate")
		if res.code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", res.code, res.stderr)
		}
	})

	t.Run("wrong pinned key fails", func(t *testing.T) {
		other, err := attest.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		res := runCommandFn(t, func() {
			cmdAudit360Gate([]string{path, "--key", hex.EncodeToString(other.Public)})
		}, "audit360", "gate")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
		if !strings.Contains(res.stderr, "does not match the pinned key") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("min-score above the report fails", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--min-score", "99"}) }, "audit360", "gate")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
		if !strings.Contains(res.stderr, "score 82 < min-score 99") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("max-risk below the report fails", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--max-risk", "moderate"}) }, "audit360", "gate")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
		if !strings.Contains(res.stderr, "risk high exceeds max-risk moderate") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("max-risk at the report level passes", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--max-risk", "HIGH"}) }, "audit360", "gate")
		if res.code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr: %s)", res.code, res.stderr)
		}
	})

	t.Run("invalid max-risk fails", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--max-risk", "bananas"}) }, "audit360", "gate")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
		if !strings.Contains(res.stderr, "invalid --max-risk") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("missing report fails", func(t *testing.T) {
		res := runCommandFn(t, func() {
			cmdAudit360Gate([]string{filepath.Join(t.TempDir(), "nope.json")})
		}, "audit360", "gate")
		if res.code != 1 {
			t.Fatalf("exit = %d, want 1", res.code)
		}
		if !strings.Contains(res.stderr, "read report") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("usage error without a report", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate(nil) }, "audit360", "gate")
		if res.code != 2 {
			t.Fatalf("exit = %d, want 2", res.code)
		}
		if !strings.Contains(res.stderr, "usage: sift audit360 gate") {
			t.Errorf("stderr = %q", res.stderr)
		}
	})

	t.Run("json verdict", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--json"}) }, "audit360", "gate")
		if res.code != 0 {
			t.Fatalf("exit = %d, want 0", res.code)
		}
		var out audit360GateJSON
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("stdout is not the gate JSON: %v\n%s", err, res.stdout)
		}
		if !out.OK || !out.ValidSignature || out.Score != 82 || out.RiskLevel != "high" {
			t.Errorf("verdict = %+v", out)
		}
	})

	t.Run("quiet pass prints nothing", func(t *testing.T) {
		res := runCommandFn(t, func() { cmdAudit360Gate([]string{path, "--quiet"}) }, "audit360", "gate")
		if res.code != 0 || res.stdout != "" {
			t.Fatalf("exit = %d stdout = %q, want 0 and empty", res.code, res.stdout)
		}
	})
}
