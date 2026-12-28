package main

// cmd_fix.go - `Sift fix --repo <path> --report <audit.json> [--apply] [--create-pr]`
//
// The report selects the deterministic rule set (through the same Classify
// categories `Sift remediate` uses), the engine rewrites every matching file,
// and the result is a standard unified diff plus a signed verification proof.
// --apply writes the files, --create-pr opens a review branch; the command
// never merges and never runs a model.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

func cmdFix() {
	var (
		repoPath      string
		reportPath    string
		outPath       string
		proofPath     string
		keyPath       string
		verifyCommand string
		apply         bool
		createPR      bool
		provider      string
		remote        string
		base          string
		branch        string
		title         string
		token         string
		apiBase       string
	)
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&repoPath, "repo", ".", "repository to scan and patch")
	fs.StringVar(&reportPath, "report", "", "audit report that selects the rules (required)")
	fs.StringVar(&outPath, "out", "remediation.patch", "unified diff output")
	fs.StringVar(&proofPath, "proof", "remediation.proof.json", "signed verification proof output")
	fs.StringVar(&keyPath, "key", "", "Ed25519 keypair PEM (default: the persistent certificate key)")
	fs.StringVar(&verifyCommand, "verify-command", "", "command to run in a sandbox copy after applying (e.g. 'go build ./...')")
	fs.BoolVar(&apply, "apply", false, "write the patched files into the repository")
	fs.BoolVar(&createPR, "create-pr", false, "open a pull request with the patched files")
	fs.StringVar(&provider, "provider", "", "PR host: github or gitlab (default: from the origin remote)")
	fs.StringVar(&remote, "remote", "", "owner/repository override (default: the origin remote)")
	fs.StringVar(&base, "base", "", "PR target branch (default: the repository's default branch)")
	fs.StringVar(&branch, "branch", "", "PR branch (default: sift-fix-<patch hash>)")
	fs.StringVar(&title, "title", "", "PR title")
	fs.StringVar(&token, "token", "", "API token (default: GITHUB_TOKEN / GITLAB_TOKEN)")
	fs.StringVar(&apiBase, "api-base", "", "API base URL (self-hosted GitHub/GitLab; default: the public API)")
	if err := fs.Parse(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printFixUsage()
			return
		}
		fatal(fmt.Errorf("fix: %w", err))
	}
	if strings.TrimSpace(reportPath) == "" {
		printFixUsage()
		fatal(fmt.Errorf("fix: --report is required"))
	}

	if err := runFix(fixOptions{
		repo: repoPath, report: reportPath, out: outPath, proof: proofPath,
		key: keyPath, verifyCommand: verifyCommand, apply: apply, createPR: createPR,
		provider: provider, remote: remote, base: base, branch: branch,
		title: title, token: token, apiBase: apiBase,
	}); err != nil {
		fatal(err)
	}
}

type fixOptions struct {
	repo, report, out, proof, key string
	verifyCommand                 string
	apply, createPR               bool
	provider, remote, base        string
	branch, title, token          string
	apiBase                       string
}

func printFixUsage() {
	fmt.Fprintln(os.Stderr, `Usage: Sift fix --repo <path> --report <audit.json> [--apply] [--create-pr]

  Reads the report's findings, selects the deterministic fix rules they map to,
  rewrites the matching source files, and writes:
    remediation.patch        a standard unified diff (git apply -able)
    remediation.proof.json   an Ed25519-signed proof of the closed-loop checks

  --apply       write the patched files into the repository
  --create-pr   open a branch + pull request (GITHUB_TOKEN / GITLAB_TOKEN)
  --verify-command "go build ./..."   run a command in a sandbox copy first

  Rules cover Go (SQL concatenation, TLS config, unlocked shared maps, missing
  security headers), Nginx, Caddy, Express/Node and Python (Django, FastAPI).`)
}

func runFix(o fixOptions) error {
	data, err := os.ReadFile(filepath.Clean(o.report)) // #nosec G304 -- operator-selected report
	if err != nil {
		return fmt.Errorf("fix: read report: %w", err)
	}
	findings, err := parseRemediationFindings(data)
	if err != nil {
		return fmt.Errorf("fix: %s: %w", o.report, err)
	}
	if len(findings) == 0 {
		return fmt.Errorf("fix: %s contains no findings", o.report)
	}
	var cats []remediate.Category
	var text strings.Builder
	for _, f := range findings {
		cats = append(cats, remediate.Classify(f.Title, f.Category, f.Description, f.Evidence, f.CWE)...)
		text.WriteString(" " + f.Title + " " + f.Category + " " + f.Description + " " + f.Evidence + " " + f.CWE)
	}
	rules := remediate.SelectRules(dedupCategories(cats), text.String(), remediate.Rules())
	if len(rules) == 0 {
		return fmt.Errorf("fix: the report's findings do not select any fix rule (supported: Go SQL/TLS/mutex/headers, Nginx, Caddy, Express, Django, FastAPI)")
	}
	ruleIDs := make([]string, len(rules))
	for i := range rules {
		ruleIDs[i] = rules[i].ID
	}
	fmt.Printf("Sift fix · %s · %d finding(s) -> %d rule(s): %s\n",
		o.repo, len(findings), len(rules), strings.Join(ruleIDs, ", "))

	res, err := remediate.Run(remediate.Options{Repo: o.repo, Rules: rules})
	if err != nil {
		return err
	}
	if !res.Changed() {
		fmt.Println("No vulnerable pattern matched the selected rules; nothing to patch.")
		return nil
	}

	// Build the unified diff.
	var patch strings.Builder
	changed := make([]remediate.FileChange, 0, len(res.Files))
	for i, f := range res.Files {
		rel := res.RelPaths()[i]
		patch.WriteString(remediate.UnifiedDiff(rel, f.Old, f.New, 3))
		changed = append(changed, remediate.FileChange{Path: rel, Content: f.New})
	}
	patchText := patch.String()
	if err := os.WriteFile(o.out, []byte(patchText), 0o644); err != nil { // #nosec G306 -- the patch is a public artifact
		return fmt.Errorf("fix: write patch: %w", err)
	}

	// Sign the closed-loop proof before touching anything.
	keyPath := o.key
	if keyPath == "" {
		keyPath = defaultCertificateKeyPath()
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		return fmt.Errorf("fix: load signing key: %w", err)
	}
	proof, err := remediate.BuildProof(res, patchText, kp, remediate.VerifyOptions{Command: o.verifyCommand})
	if err != nil {
		return err
	}
	if err := remediate.WriteProof(o.proof, proof); err != nil {
		return fmt.Errorf("fix: write proof: %w", err)
	}
	fmt.Printf("  patch  %s (%d file(s), %d fix(es))\n", o.out, len(res.Files), len(res.Fixes()))
	fmt.Printf("  proof  %s (verified: %v)\n", o.proof, proof.Verified)
	if !proof.Verified {
		for _, c := range proof.Checks {
			if c.Status == "FAIL" {
				fmt.Fprintf(os.Stderr, "  FAIL %s: %s\n", c.Name, c.Detail)
			}
		}
		return fmt.Errorf("fix: the patch failed verification; nothing was applied")
	}

	if o.apply {
		for _, f := range res.Files {
			if err := os.WriteFile(f.Path, f.New, 0o644); err != nil { // #nosec G306 -- source files keep their normal permissions
				return fmt.Errorf("fix: apply %s: %w", f.Path, err)
			}
		}
		fmt.Printf("  applied to %d file(s)\n", len(res.Files))
	}

	if o.createPR {
		pr, err := openFixPR(o, res, changed)
		if err != nil {
			return err
		}
		fmt.Printf("  pull request %s (#%d) on branch %s\n", pr.URL, pr.Number, pr.Branch)
	}
	return nil
}

func dedupCategories(in []remediate.Category) []remediate.Category {
	seen := map[remediate.Category]bool{}
	var out []remediate.Category
	for _, c := range in {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// openFixPR resolves the remote and token and opens the review branch.
func openFixPR(o fixOptions, res *remediate.Result, files []remediate.FileChange) (*remediate.PRResult, error) {
	provider, owner, name := o.provider, "", ""
	if o.remote != "" {
		owner, name, _ = strings.Cut(strings.Trim(o.remote, "/"), "/")
		if provider == "" {
			if p, _, _, err := remediate.DetectRemote(o.repo); err == nil {
				provider = p
			} else {
				provider = "github"
			}
		}
	} else {
		p, ow, rp, err := remediate.DetectRemote(o.repo)
		if err != nil {
			return nil, fmt.Errorf("fix: --create-pr needs --remote owner/repository (no usable origin remote: %v)", err)
		}
		provider, owner, name = p, ow, rp
	}
	if owner == "" || name == "" {
		return nil, fmt.Errorf("fix: --remote must be owner/repository")
	}
	if provider == "" {
		provider = "github"
	}
	token := o.token
	if token == "" {
		token = remediate.TokenFromEnv(provider)
	}
	if token == "" {
		return nil, fmt.Errorf("fix: no token for %s (set GITHUB_TOKEN or GITLAB_TOKEN, or pass --token)", provider)
	}
	branch := o.branch
	if branch == "" {
		branch = "sift-fix-" + proofBranchSuffix(o)
	}
	title := o.title
	if title == "" {
		title = fmt.Sprintf("fix(security): %d deterministic remediation(s) by Sift", len(res.Files))
	}
	body := fmt.Sprintf("Applied %d fix(es) across %d file(s) with the Sift deterministic patch engine.\n\n", len(res.Fixes()), len(res.Files))
	for _, f := range res.Fixes() {
		body += fmt.Sprintf("- `%s` in `%s`%s\n", f.RuleID, filepath.Base(f.Path), lineSuffix(f.Line))
	}
	body += "\nEvery fix was re-checked against the patched source; the signed proof is `" + o.proof + "`.\n"
	return remediate.CreatePR(context.Background(), files, remediate.PROptions{
		Provider: provider, Owner: owner, Repo: name, Base: o.base, Branch: branch,
		Title: title, Body: body, Token: token, APIBase: o.apiBase,
	})
}

// proofBranchSuffix derives a stable branch suffix from the patch hash.
func proofBranchSuffix(o fixOptions) string {
	data, err := os.ReadFile(filepath.Clean(o.proof)) // #nosec G304 -- operator-selected proof
	if err != nil {
		return "review"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:4])
}

func lineSuffix(line int) string {
	if line == 0 {
		return ""
	}
	return fmt.Sprintf(" (line %d)", line)
}
