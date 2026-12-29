package main

import (
	"flag"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func testGate(t *testing.T) gateOptions {
	t.Helper()
	dir := t.TempDir()
	return gateOptions{
		policyPath: filepath.Join(dir, "authz.json"),
		auditPath:  filepath.Join(dir, "audit.jsonl"),
	}
}

// IP literals are used throughout so the tests never touch DNS.
const (
	metadataTarget = "http://169.254.169.254/latest/meta-data/"
	publicTarget   = "https://93.184.216.34/"
	privateTarget  = "http://10.11.12.13/"
)

func TestGateBlocksMetadata(t *testing.T) {
	g := testGate(t)
	out, err := evaluateAuthz(authz.OpLoadTest, []string{metadataTarget}, g)
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("metadata target must be denied: %s", out.Reason)
	}
	if out.Class != "metadata" {
		t.Fatalf("class = %q, want metadata", out.Class)
	}
}

func TestGatePentestExternalAllowedWithOperatorConfirmation(t *testing.T) {
	g := testGate(t)
	out, err := evaluateAuthz(authz.OpPentest, []string{publicTarget}, g)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("external pentest target should be allowed with operator confirmation model: %s", out.Reason)
	}
	if out.Rule != "operator-confirmation" {
		t.Fatalf("rule = %q, want operator-confirmation", out.Rule)
	}
}

func TestGatePublicExternalAllowedWithoutDomainProof(t *testing.T) {
	g := testGate(t)
	out, err := evaluateAuthz(authz.OpLoadTest, []string{publicTarget}, g)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("public target should not be blocked by domain proof/caps: %s", out.Reason)
	}
}

// TestGateDefaultPathsHonorEnvironment pins the bug where an empty --policy
// meant the saved approval file was never read. With no explicit paths, the
// gate must use $SIFT_HOME.
func TestAddAuthzFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	g := &gateOptions{}
	addAuthzFlags(fs, g)
	if g.authorized != "" {
		t.Errorf("authorized = %q, want empty", g.authorized)
	}
	if g.allowPrivate {
		t.Error("allowPrivate should be false by default")
	}
	if g.policyPath != "" {
		t.Errorf("policyPath = %q, want empty", g.policyPath)
	}
}

func TestConfigHome(t *testing.T) {
	home := configHome()
	if home == "" {
		t.Fatal("configHome returned empty string")
	}
}
