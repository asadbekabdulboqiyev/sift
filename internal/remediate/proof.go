package remediate

// proof.go - the closed-loop verification runner and the signed fix proof.
//
// After the engine produces a patch, verification re-runs the exact rules that
// fired against the patched content: a rule that still matches means the fix
// did not close the finding. Every patched Go file must also still parse (the
// formatter guarantees it, the check proves it), and an optional operator
// command (for example `go build ./...` or a project test) runs inside a
// throwaway sandbox copy of the repository with the patch applied.
//
// The verdict is serialized as a JSON proof and signed with the same Ed25519
// identity the certificate stack uses, so a reviewer can verify offline that
// this patch was checked and passed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// ProofFormat is the fix-proof document tag.
const ProofFormat = "sift-fix-proof/v1"

// Check is one verification step.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, FAIL or SKIP
	Detail string `json:"detail,omitempty"`
}

// Proof is the signed verification record written next to the patch.
type Proof struct {
	Format      string   `json:"format"`
	CreatedAt   string   `json:"created_at"`
	Repo        string   `json:"repo"`
	PatchSHA256 string   `json:"patch_sha256"`
	Files       int      `json:"files"`
	Fixes       int      `json:"fixes"`
	Rules       []string `json:"rules"`
	Verified    bool     `json:"verified"`
	Checks      []Check  `json:"checks"`
	PublicKey   string   `json:"public_key"`
	Signature   string   `json:"signature"`
}

// VerifyOptions configures the closed-loop runner.
type VerifyOptions struct {
	// Command, when set, runs in a sandbox copy with the patch applied.
	Command string
	// Timeout bounds that command (default 5 minutes).
	Timeout time.Duration
}

// proofMessage is the exact byte string the signature covers. It is a fixed
// concatenation (not JSON) so the verdicts cannot be re-ordered or re-encoded
// under the signature.
func proofMessage(p *Proof) []byte {
	var sb strings.Builder
	sb.WriteString(ProofFormat)
	sb.WriteByte(0)
	sb.WriteString(p.PatchSHA256)
	sb.WriteByte(0)
	sb.WriteString(strconv.FormatBool(p.Verified))
	for _, c := range p.Checks {
		sb.WriteByte(0)
		sb.WriteString(c.Name)
		sb.WriteByte('=')
		sb.WriteString(c.Status)
	}
	return []byte(sb.String())
}

// BuildProof verifies the patch and signs the verdict.
func BuildProof(res *Result, patch string, kp *attest.Keypair, opts VerifyOptions) (*Proof, error) {
	if res == nil || kp == nil {
		return nil, fmt.Errorf("fix proof: result and keypair are required")
	}
	sum := sha256.Sum256([]byte(patch))
	p := &Proof{
		Format:      ProofFormat,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Repo:        res.Repo,
		PatchSHA256: hex.EncodeToString(sum[:]),
		Files:       len(res.Files),
		Fixes:       len(res.Fixes()),
		PublicKey:   attest.PublicKeyHex(kp.Public),
	}
	if patch == "" {
		p.Checks = append(p.Checks, Check{Name: "patch", Status: "FAIL", Detail: "the patch is empty"})
	} else {
		p.Checks = append(p.Checks, Check{Name: "patch", Status: "PASS", Detail: fmt.Sprintf("%d file(s), %d fix(es)", p.Files, p.Fixes)})
	}

	// Closed loop: every rule that fired must stop matching the patched file.
	byID := map[string]Rule{}
	for _, r := range Rules() {
		byID[r.ID] = r
	}
	rules := map[string]bool{}
	for _, f := range res.Files {
		rel := relPath(res.Repo, f.Path)
		for _, fx := range f.Fixes {
			rules[fx.RuleID] = true
			r, ok := byID[fx.RuleID]
			if !ok {
				p.Checks = append(p.Checks, Check{Name: "recheck:" + rel, Status: "FAIL", Detail: "unknown rule " + fx.RuleID})
				continue
			}
			_, again, err := r.Apply(f.Path, f.New)
			switch {
			case err != nil:
				p.Checks = append(p.Checks, Check{Name: "recheck:" + rel, Status: "FAIL", Detail: fmt.Sprintf("%s after the fix: %v", fx.RuleID, err)})
			case len(again) > 0:
				p.Checks = append(p.Checks, Check{Name: "recheck:" + rel, Status: "FAIL", Detail: fx.RuleID + " still matches after the fix"})
			default:
				p.Checks = append(p.Checks, Check{Name: "recheck:" + rel, Status: "PASS", Detail: fx.RuleID + " no longer matches"})
			}
		}
		if KindForPath(f.Path) == KindGo {
			// The formatted output must parse; a corrupt patch would fail here.
			if _, err := parser.ParseFile(token.NewFileSet(), f.Path, f.New, 0); err != nil {
				p.Checks = append(p.Checks, Check{Name: "go-parse:" + rel, Status: "FAIL", Detail: err.Error()})
			} else {
				p.Checks = append(p.Checks, Check{Name: "go-parse:" + rel, Status: "PASS", Detail: "the patched file is valid Go"})
			}
		}
	}

	// Optional operator command, in a sandbox copy so the real repo is untouched.
	if strings.TrimSpace(opts.Command) != "" {
		check := runVerifyCommand(res, opts)
		p.Checks = append(p.Checks, check)
	}

	p.Verified = true
	for _, c := range p.Checks {
		if c.Status == "FAIL" {
			p.Verified = false
		}
	}
	for id := range rules {
		p.Rules = append(p.Rules, id)
	}
	sort.Strings(p.Rules)

	sig, err := attest.Sign(kp, proofMessage(p))
	if err != nil {
		return nil, fmt.Errorf("fix proof: sign: %w", err)
	}
	p.Signature = hex.EncodeToString(sig)
	return p, nil
}

func relPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

// runVerifyCommand copies the repo, applies the patch and runs the command.
func runVerifyCommand(res *Result, opts VerifyOptions) Check {
	dir, cleanup, err := Sandbox(res)
	if err != nil {
		return Check{Name: "command", Status: "FAIL", Detail: "sandbox: " + err.Error()}
	}
	defer cleanup()
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	out, err := runShell(dir, opts.Command, timeout)
	detail := opts.Command
	if trimmed := strings.TrimSpace(out); trimmed != "" {
		if len(trimmed) > 4000 {
			trimmed = trimmed[:4000] + "…"
		}
		detail += ": " + strings.ReplaceAll(trimmed, "\n", " | ")
	}
	if err != nil {
		return Check{Name: "command", Status: "FAIL", Detail: detail + ": " + err.Error()}
	}
	return Check{Name: "command", Status: "PASS", Detail: detail}
}

// Sandbox copies the repository to a temp directory and applies the patch
// there. Dot directories (.git) are skipped; everything else is copied so a
// build command sees the same tree.
func Sandbox(res *Result) (dir string, cleanup func(), err error) {
	tmp, err := os.MkdirTemp("", "sift-fix-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }
	err = filepath.WalkDir(res.Repo, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(res.Repo, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(tmp, rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o750)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path) // #nosec G304,G122 -- path comes from the operator-selected repo walk
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644) // #nosec G306,G703 -- a sandbox copy of source files, not secrets
	})
	if err != nil {
		cleanup()
		return "", nil, err
	}
	for _, f := range res.Files {
		target := filepath.Join(tmp, relPath(res.Repo, f.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.WriteFile(target, f.New, 0o644); err != nil { // #nosec G306,G703 -- a sandbox copy of source files, not secrets
			cleanup()
			return "", nil, err
		}
	}
	return tmp, cleanup, nil
}

// runShell runs one command through the platform shell in dir.
func runShell(dir, command string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var cmd *exec.Cmd
	if shell := os.Getenv("COMSPEC"); shell != "" {
		cmd = exec.CommandContext(ctx, shell, "/C", command) // #nosec G204,G702 -- the operator supplies the verification command on purpose
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", command) // #nosec G204,G702 -- the operator supplies the verification command on purpose
	}
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// VerifyProof checks a proof offline: shapes, the patch digest and the
// signature. It returns nil only when the proof says a verified patch and the
// signature is genuine.
func VerifyProof(p *Proof, patch []byte) error {
	if p == nil {
		return fmt.Errorf("fix proof: nil")
	}
	if p.Format != ProofFormat {
		return fmt.Errorf("fix proof: format %q is not %q", p.Format, ProofFormat)
	}
	if !p.Verified {
		return fmt.Errorf("fix proof: the recorded verdict is not verified")
	}
	if patch != nil {
		sum := sha256.Sum256(patch)
		if hex.EncodeToString(sum[:]) != p.PatchSHA256 {
			return fmt.Errorf("fix proof: patch digest does not match the signed one")
		}
	}
	pub, err := attest.ParsePublicKeyHex(p.PublicKey)
	if err != nil {
		return fmt.Errorf("fix proof: public key: %w", err)
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || len(sig) != 64 {
		return fmt.Errorf("fix proof: malformed signature")
	}
	if !attest.VerifySig(pub, proofMessage(p), sig) {
		return fmt.Errorf("fix proof: signature is invalid")
	}
	return nil
}

// WriteProof writes the proof JSON.
func WriteProof(path string, p *Proof) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644) // #nosec G306 -- the proof is a public document
}

// LoadProof reads a proof JSON.
func LoadProof(path string) (*Proof, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected proof file
	if err != nil {
		return nil, err
	}
	var p Proof
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("fix proof: %w", err)
	}
	return &p, nil
}
