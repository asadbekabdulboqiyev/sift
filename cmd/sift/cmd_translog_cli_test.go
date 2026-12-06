package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTranslogBundleCLI drives the real dispatch: anchor an artifact, export a
// bundle, then verify it with no log access (the --dir flag points at an empty
// directory so the verification cannot fall back to the local log).
func TestTranslogBundleCLI(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	dir := t.TempDir()
	artifact := filepath.Join(dir, "artifact.json")
	if err := os.WriteFile(artifact, []byte(`{"certificate_id":"ss-cert-cli"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	res := runCommandFn(t, cmdTranslog, "translog", "anchor", "--file", artifact, "--kind", "certificate", "--id", "ss-cert-cli")
	if res.code != 0 {
		t.Fatalf("anchor exit = %d, stderr = %s", res.code, res.stderr)
	}

	res = runCommandFn(t, cmdTranslog, "translog", "bundle", "--artifact", artifact, "--witness-cosign")
	if res.code != 0 {
		t.Fatalf("bundle exit = %d, stderr = %s", res.code, res.stderr)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, []byte(res.stdout), 0o644); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.stdout, `"witness_cosignature"`) {
		t.Errorf("bundle has no witness cosignature: %s", res.stdout)
	}

	empty := t.TempDir()
	res = runCommandFn(t, cmdTranslog, "translog", "verify-bundle", "--dir", empty, "--bundle", bundlePath, "--artifact", artifact, "--require-witness")
	if res.code != 0 {
		t.Fatalf("verify-bundle exit = %d, stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stderr, "PASS") || !strings.Contains(res.stderr, "witness cosigned") {
		t.Errorf("verify-bundle output = %q", res.stderr)
	}

}
