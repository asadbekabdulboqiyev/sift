package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// fixtureResult runs the engine over a copy of the fixture repository.
func fixtureResult(t *testing.T) *Result {
	t.Helper()
	res, err := Run(Options{Repo: copyFixture(t)})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed() {
		t.Fatal("the fixture repo produced no fixes")
	}
	return res
}

func fixturePatch(t *testing.T, res *Result) string {
	t.Helper()
	var sb strings.Builder
	for i, f := range res.Files {
		sb.WriteString(UnifiedDiff(res.RelPaths()[i], f.Old, f.New, 3))
	}
	return sb.String()
}

func TestBuildProofVerifies(t *testing.T) {
	res := fixtureResult(t)
	patch := fixturePatch(t, res)
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildProof(res, patch, kp, VerifyOptions{})
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	if !p.Verified {
		t.Fatalf("proof is not verified: %+v", p.Checks)
	}
	if p.Files != 5 || p.Fixes == 0 || len(p.Rules) == 0 {
		t.Fatalf("proof summary = %+v", p)
	}
	for _, c := range p.Checks {
		if c.Status == "FAIL" {
			t.Fatalf("failing check: %+v", c)
		}
	}
	if err := VerifyProof(p, []byte(patch)); err != nil {
		t.Fatalf("VerifyProof: %v", err)
	}

	// Round trip through disk.
	path := filepath.Join(t.TempDir(), "proof.json")
	if err := WriteProof(path, p); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadProof(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(loaded, []byte(patch)); err != nil {
		t.Fatalf("loaded proof: %v", err)
	}
}

func TestVerifyProofRejectsTampering(t *testing.T) {
	res := fixtureResult(t)
	patch := fixturePatch(t, res)
	kp, _ := attest.GenerateKeypair()
	p, err := BuildProof(res, patch, kp, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(p, []byte(patch+"x")); err == nil {
		t.Error("a different patch was accepted")
	}
	for name, mutate := range map[string]func(q *Proof){
		"verified flag": func(q *Proof) { q.Verified = !q.Verified },
		"check status":  func(q *Proof) { q.Checks[0].Status = "FAIL" },
		"check order":   func(q *Proof) { q.Checks[0], q.Checks[1] = q.Checks[1], q.Checks[0] },
		"patch hash":    func(q *Proof) { q.PatchSHA256 = strings.Repeat("ab", 32) },
		"public key":    func(q *Proof) { q.PublicKey = strings.Repeat("ab", 32) },
		"signature":     func(q *Proof) { q.Signature = strings.Repeat("0", 128) },
	} {
		q := *p
		q.Checks = append([]Check(nil), p.Checks...)
		mutate(&q)
		if err := VerifyProof(&q, nil); err == nil {
			t.Errorf("%s: tampered proof accepted", name)
		}
	}
	// An unverified proof is refused even with a genuine signature.
	failing := *p
	failing.Verified = false
	if err := VerifyProof(&failing, nil); err == nil {
		t.Error("an unverified proof was accepted")
	}
}

func TestBuildProofDetectsAnIneffectiveFix(t *testing.T) {
	res := fixtureResult(t)
	// Pretend the engine claimed a fix but left the file untouched: the
	// closed-loop recheck must notice.
	res.Files[0].New = res.Files[0].Old
	kp, _ := attest.GenerateKeypair()
	p, err := BuildProof(res, "patch", kp, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Verified {
		t.Fatal("a no-op fix was recorded as verified")
	}
	found := false
	for _, c := range p.Checks {
		if strings.HasPrefix(c.Name, "recheck:") && c.Status == "FAIL" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no failing recheck in %+v", p.Checks)
	}
}

func TestBuildProofRunsTheCommandInASandbox(t *testing.T) {
	res := fixtureResult(t)
	kp, _ := attest.GenerateKeypair()
	p, err := BuildProof(res, "patch", kp, VerifyOptions{Command: "test -f main.go && grep -q 'mu.Lock()' main.go"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified {
		t.Fatalf("sandbox command failed: %+v", p.Checks)
	}
	// The real repo is untouched by the sandbox run.
	raw, err := os.ReadFile(filepath.Join(res.Repo, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "mu.Lock()") {
		t.Fatal("the sandbox command modified the real repository")
	}

	bad, err := BuildProof(res, "patch", kp, VerifyOptions{Command: "exit 3"})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Verified {
		t.Fatal("a failing command was recorded as verified")
	}
}
