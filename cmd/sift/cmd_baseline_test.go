package main

// cmd_baseline_test.go — in-process coverage of the baseline CLI contract:
// subcommand dispatch, flag parsing, rendered verdicts and exit codes.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// Tracked under testdata/ so this test also passes on a clean checkout.
const baselineFixtureReport = "../../testdata/quick-test.json"

func runBaselineCLI(t *testing.T, args ...string) cliRunResult {
	t.Helper()
	return runCommandFn(t, cmdBaseline, args...)
}

func baselineIsolatedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	return home
}

func baselineSyntheticReport() *report.Report {
	return &report.Report{
		Name:          "golden",
		BaseURL:       "http://127.0.0.1:9301/hit",
		LoadProfile:   "steady",
		StartedAt:     time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC),
		EndedAt:       time.Date(2026, 11, 28, 10, 0, 10, 0, time.UTC),
		TotalRequests: 50000,
		TotalErrors:   50,
		ErrorRatePct:  0.1,
		RPS:           5000,
		Overall: report.StepReport{
			Name: "overall",
			P50:  10 * time.Millisecond,
			P95:  30 * time.Millisecond,
			P99:  45 * time.Millisecond,
			Avg:  12 * time.Millisecond,
		},
	}
}

func writeBaselineReport(t *testing.T, dir, name string, mutate func(*report.Report)) string {
	t.Helper()
	r := baselineSyntheticReport()
	if mutate != nil {
		mutate(r)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

func extractBaselineDigest(stdout string) string {
	const marker = "digest="
	i := strings.Index(stdout, marker)
	if i < 0 {
		return ""
	}
	rest := stdout[i+len(marker):]
	if end := strings.IndexAny(rest, " \n\t)"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

func TestBaselineCLICommandTokenShape(t *testing.T) {
	baselineIsolatedHome(t)
	// Production dispatch passes the "baseline" token through; the in-process
	// harness normally omits it. Both shapes must select the same subcommand.
	res := runBaselineCLI(t, "baseline", "save", "--name", "golden", "--report", baselineFixtureReport)
	if res.code != 0 {
		t.Fatalf("save with command token exit = %d, stderr: %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "saved golden (digest=") {
		t.Errorf("unexpected save output: %s", res.stdout)
	}
}

func TestBaselineCLISaveCheckPass(t *testing.T) {
	baselineIsolatedHome(t)
	saved := runBaselineCLI(t, "save", "--name", "golden", "--report", baselineFixtureReport)
	if saved.code != 0 {
		t.Fatalf("save exit = %d, stderr: %s", saved.code, saved.stderr)
	}
	if !strings.Contains(saved.stdout, "saved golden (digest=") {
		t.Errorf("unexpected save output: %s", saved.stdout)
	}

	checked := runBaselineCLI(t, "check", "--report", baselineFixtureReport, "--name", "golden")
	if checked.code != 0 {
		t.Fatalf("check exit = %d, stderr: %s\nstdout: %s", checked.code, checked.stderr, checked.stdout)
	}
	for _, want := range []string{"BASELINE & DRIFT", "digest=", "signature=verified", "VERDICT: PASS"} {
		if !strings.Contains(checked.stdout, want) {
			t.Errorf("check output missing %q:\n%s", want, checked.stdout)
		}
	}
}

func TestBaselineCLICheckFailExitCode(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	currentPath := writeBaselineReport(t, home, "slow.json", func(r *report.Report) {
		r.Overall.P95 = 35400 * time.Microsecond // +18%
	})
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}

	res := runBaselineCLI(t, "check", "--report", currentPath, "--name", "golden")
	if res.code != 1 {
		t.Fatalf("check exit = %d, want 1; stdout: %s stderr: %s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"FAIL (CI gate)", "p95 +18.0% exceeds 10.0% limit"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("check output missing %q:\n%s", want, res.stdout)
		}
	}
}

func TestBaselineCLIWarnAndStrict(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	currentPath := writeBaselineReport(t, home, "warn.json", func(r *report.Report) {
		r.Overall.P95 = 32700 * time.Microsecond // +9%, under the 10% limit
	})
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}

	warn := runBaselineCLI(t, "check", "--report", currentPath, "--name", "golden")
	if warn.code != 0 {
		t.Fatalf("WARN exit = %d, want 0; stdout: %s", warn.code, warn.stdout)
	}
	if !strings.Contains(warn.stdout, "VERDICT: WARN") {
		t.Errorf("WARN verdict missing:\n%s", warn.stdout)
	}

	strict := runBaselineCLI(t, "check", "--report", currentPath, "--name", "golden", "--strict")
	if strict.code != 1 {
		t.Fatalf("strict exit = %d, want 1; stdout: %s", strict.code, strict.stdout)
	}
	for _, want := range []string{"VERDICT: FAIL", "strict mode: warnings are CI failures"} {
		if !strings.Contains(strict.stdout, want) {
			t.Errorf("strict output missing %q:\n%s", want, strict.stdout)
		}
	}
}

func TestBaselineCLICustomThresholdFlag(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	currentPath := writeBaselineReport(t, home, "slow.json", func(r *report.Report) {
		r.Overall.P95 = 35400 * time.Microsecond
	})
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	res := runBaselineCLI(t, "check", "--report", currentPath, "--name", "golden", "--max-p95-pct", "25")
	if res.code != 0 {
		t.Fatalf("relaxed check exit = %d, want 0; stdout: %s", res.code, res.stdout)
	}
	if !strings.Contains(res.stdout, "increase <= 25.0%") {
		t.Errorf("custom limit not rendered:\n%s", res.stdout)
	}
}

func TestBaselineCLIListVerifyAndTampering(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save golden: %d %s", res.code, res.stderr)
	}
	if res := runBaselineCLI(t, "save", "--name", "second", "--report", basePath); res.code != 0 {
		t.Fatalf("save second: %d %s", res.code, res.stderr)
	}

	list := runBaselineCLI(t, "list")
	if list.code != 0 {
		t.Fatalf("list exit = %d, stderr: %s", list.code, list.stderr)
	}
	for _, want := range []string{"golden", "second", "2026-11-28"} {
		if !strings.Contains(list.stdout, want) {
			t.Errorf("list output missing %q:\n%s", want, list.stdout)
		}
	}
	verified := runBaselineCLI(t, "verify", "--name", "golden")
	if verified.code != 0 || !strings.Contains(verified.stdout, "OK golden (digest=") {
		t.Fatalf("verify exit = %d, output: %s %s", verified.code, verified.stdout, verified.stderr)
	}

	path := filepath.Join(home, "baselines", "golden.json")
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned temp dir
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	tampered := bytes.Replace(data, []byte(`"name": "golden"`), []byte(`"name": "golder"`), 1)
	if bytes.Equal(data, tampered) {
		t.Fatal("fixture name not found in baseline file")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write tampered baseline: %v", err)
	}

	badVerify := runBaselineCLI(t, "verify", "--name", "golden")
	if badVerify.code != 1 || !strings.Contains(badVerify.stdout, "INVALID golden") {
		t.Fatalf("tampered verify exit = %d, output: %s", badVerify.code, badVerify.stdout)
	}
	badCheck := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden")
	if badCheck.code != 1 || !strings.Contains(badCheck.stdout, "baseline integrity check failed") ||
		!strings.Contains(badCheck.stdout, "signature=INVALID") {
		t.Fatalf("tampered check exit = %d, output: %s", badCheck.code, badCheck.stdout)
	}
}

func TestBaselineCLIKeyPinning(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	keyA := filepath.Join(home, "signer.pem")
	keyB := filepath.Join(home, "other.pem")
	for _, key := range []string{keyA, keyB} {
		kp, err := attest.GenerateKeypair()
		if err != nil {
			t.Fatalf("GenerateKeypair: %v", err)
		}
		if err := attest.SaveKeypairPEM(kp, key); err != nil {
			t.Fatalf("SaveKeypairPEM: %v", err)
		}
	}
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath, "--key", keyA); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	if res := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden", "--key", keyA); res.code != 0 {
		t.Fatalf("pinned check: %d %s", res.code, res.stderr)
	}
	res := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden", "--key", keyB)
	if res.code != 1 || !strings.Contains(res.stdout, "does not match pinned key") {
		t.Fatalf("wrong pinned key exit = %d, output: %s", res.code, res.stdout)
	}
}

func TestBaselineCLILatestBaseline(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)

	first := runBaselineCLI(t, "save", "--name", "first", "--report", basePath)
	if first.code != 0 {
		t.Fatalf("save first: %d %s", first.code, first.stderr)
	}
	fullDigest := extractBaselineDigest(first.stdout)
	if len(fullDigest) != 64 {
		t.Fatalf("digest = %q, want 64 hex chars", fullDigest)
	}
	firstDigest := fullDigest[:12]
	if res := runBaselineCLI(t, "save", "--name", "second", "--report", basePath); res.code != 0 {
		t.Fatalf("save second: %d %s", res.code, res.stderr)
	}
	// Make the first baseline unambiguously newest without sleeping.
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(home, "baselines", "first.json"), future, future); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	res := runBaselineCLI(t, "check", "--report", basePath)
	if res.code != 0 {
		t.Fatalf("check latest exit = %d, stdout: %s stderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "digest="+firstDigest) {
		t.Errorf("check did not select latest baseline %q:\n%s", firstDigest, res.stdout)
	}
}

func TestBaselineCLIUsageErrors(t *testing.T) {
	baselineIsolatedHome(t)
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"no subcommand", nil, 2},
		{"unknown subcommand", []string{"bogus"}, 2},
		{"save without flags", []string{"save"}, 2},
		{"unsafe name", []string{"save", "--name", "../escape", "--report", baselineFixtureReport}, 2},
		{"missing report", []string{"check", "--report", filepath.Join(t.TempDir(), "missing.json")}, 2},
		{"negative threshold", []string{"check", "--report", baselineFixtureReport, "--max-p95-pct", "-1"}, 2},
		{"unknown flag", []string{"check", "--report", baselineFixtureReport, "--nope"}, 2},
		{"verify without name", []string{"verify"}, 2},
		{"help", []string{"--help"}, 0},
		{"NaN threshold", []string{"check", "--report", baselineFixtureReport, "--max-p95-pct", "NaN"}, 2},
		{"Inf threshold", []string{"check", "--report", baselineFixtureReport, "--max-p99-pct", "Inf"}, 2},
		{"empty key pin", []string{"check", "--report", baselineFixtureReport, "--key", ""}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := runBaselineCLI(t, tc.args...)
			if res.code != tc.wantCode {
				t.Errorf("exit = %d, want %d; stdout: %s stderr: %s", res.code, tc.wantCode, res.stdout, res.stderr)
			}
		})
	}
}

func TestBaselineCLIRejectsAllNonFiniteThresholds(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	for _, flag := range []string{"--max-p95-pct", "--max-p99-pct", "--max-error-pct", "--min-rps-pct"} {
		for _, value := range []string{"NaN", "Inf", "-Inf"} {
			res := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden", flag, value)
			if res.code != 2 || !strings.Contains(res.stderr, "must be a finite number") {
				t.Errorf("%s %s: exit=%d stderr=%s", flag, value, res.code, res.stderr)
			}
		}
	}
}

func TestBaselineCLIEmptyKeyCannotDisablePin(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	for _, args := range [][]string{
		{"check", "--report", basePath, "--name", "golden", "--key", ""},
		{"check", "--report", basePath, "--name", "golden", "--key", "   "},
		{"verify", "--name", "golden", "--key", ""},
		{"verify", "--name", "golden", "--key", "   "},
	} {
		res := runBaselineCLI(t, args...)
		if res.code != 2 || !strings.Contains(res.stderr, "--key cannot be empty") {
			t.Errorf("%v: exit=%d stderr=%s", args, res.code, res.stderr)
		}
	}
}

func TestBaselineCLIVerifyKeyPin(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	keyPath := filepath.Join(home, "baseline-key.pem")
	if res := runBaselineCLI(t, "verify", "--name", "golden", "--key", keyPath); res.code != 0 {
		t.Fatalf("verify with correct pin: %d %s", res.code, res.stdout)
	}
	otherKey := filepath.Join(t.TempDir(), "other.pem")
	if _, _, err := attest.LoadOrCreateKeypairPEM(otherKey); err != nil {
		t.Fatalf("LoadOrCreateKeypairPEM: %v", err)
	}
	bad := runBaselineCLI(t, "verify", "--name", "golden", "--key", otherKey)
	if bad.code != 1 || !strings.Contains(bad.stdout, "does not match pinned key") {
		t.Fatalf("verify with wrong pin: exit=%d stdout=%s", bad.code, bad.stdout)
	}
	if !strings.Contains(bad.stdout, "FAIL golden:") ||
		!strings.Contains(bad.stdout, "(signature is valid)") ||
		strings.Contains(bad.stdout, "INVALID golden:") {
		t.Errorf("verify pin mismatch misclassified as integrity failure:\n%s", bad.stdout)
	}
	check := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden", "--key", otherKey)
	if check.code != 1 {
		t.Fatalf("check with wrong pin: exit=%d stdout=%s", check.code, check.stdout)
	}
	// The signature is valid; only the signer identity is wrong. Diagnostics
	// must not claim the cryptographic signature failed.
	if !strings.Contains(check.stdout, "signature=verified") || strings.Contains(check.stdout, "signature=INVALID") {
		t.Errorf("pin mismatch misreported as invalid signature:\n%s", check.stdout)
	}
	if strings.Contains(check.stdout, "digest=unverified") || strings.Contains(check.stdout, "digest=  ") {
		t.Errorf("pin mismatch omitted a valid digest:\n%s", check.stdout)
	}
}

func TestBaselineCLIListInvalidBaselineFails(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	path := filepath.Join(home, "baselines", "golden.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(data), `"version": 1`, `"version": 2`, 1)
	if tampered == string(data) {
		t.Fatal("test fixture did not contain the version field")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	res := runBaselineCLI(t, "list")
	if res.code != 1 || !strings.Contains(res.stdout, "MALFORMED:") {
		t.Fatalf("list with invalid baseline: exit=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
}

func TestBaselineCLIMalformedBaselineIsNotBlamedOnSignature(t *testing.T) {
	home := baselineIsolatedHome(t)
	basePath := writeBaselineReport(t, home, "base.json", nil)
	if res := runBaselineCLI(t, "save", "--name", "golden", "--report", basePath); res.code != 0 {
		t.Fatalf("save: %d %s", res.code, res.stderr)
	}
	path := filepath.Join(home, "baselines", "golden.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(data), `"version": 1`, `"version": 2`, 1)
	if tampered == string(data) {
		t.Fatal("test fixture did not contain the version field")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	check := runBaselineCLI(t, "check", "--report", basePath, "--name", "golden")
	if check.code != 1 || !strings.Contains(check.stdout, "signature=MALFORMED") ||
		strings.Contains(check.stdout, "signature=INVALID") {
		t.Fatalf("check malformed: exit=%d stdout=%s stderr=%s", check.code, check.stdout, check.stderr)
	}
	verify := runBaselineCLI(t, "verify", "--name", "golden")
	if verify.code != 1 || !strings.Contains(verify.stdout, "MALFORMED golden:") {
		t.Fatalf("verify malformed: exit=%d stdout=%s", verify.code, verify.stdout)
	}
	list := runBaselineCLI(t, "list")
	if list.code != 1 || !strings.Contains(list.stdout, "MALFORMED:") {
		t.Fatalf("list malformed: exit=%d stdout=%s", list.code, list.stdout)
	}
}

func TestPinnedBaselineKeyHexReportsBothParseErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.pem")
	badPEM := "-----BEGIN PRIVATE KEY-----\nnot-valid-base64!\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(path, []byte(badPEM), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	_, err := pinnedBaselineKeyHex(path)
	if err == nil || !strings.Contains(err.Error(), "public key:") ||
		!strings.Contains(err.Error(), "keypair:") {
		t.Fatalf("pinnedBaselineKeyHex err = %v, want both public key and keypair causes", err)
	}
}

func TestBaselineCLIListParseErrorIsMalformed(t *testing.T) {
	home := baselineIsolatedHome(t)
	dir := filepath.Join(home, "baselines")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("not-json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	res := runBaselineCLI(t, "list")
	if res.code != 1 || !strings.Contains(res.stdout, "broken\tMALFORMED:") ||
		strings.Contains(res.stdout, "broken\tINVALID:") {
		t.Fatalf("list broken JSON: exit=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
}

func TestBaselineCLISubcommandHelpUsesStdout(t *testing.T) {
	baselineIsolatedHome(t)
	res := runBaselineCLI(t, "save", "--help")
	if res.code != 0 || !strings.Contains(res.stdout, "Usage: Sift baseline") {
		t.Fatalf("save --help: exit=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
}
