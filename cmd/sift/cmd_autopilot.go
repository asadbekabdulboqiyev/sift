package main

// cmd_autopilot.go - `Sift autopilot --target <url> [--repo <path>] [--shield-admin <addr>]`
//
// The CLI wiring of the closed defense loop (internal/autopilot):
//
//	discover       fuzz-logic sequence from --spec, through the scan guard
//	confirm        every logic-fuzzer finding is a confirmed exploit
//	virtual-patch  POST /api/shield/ban (needs --shield-admin; the client IP
//	               comes from the finding or from shield forensic receipts)
//	remediate      internal/remediate patch + signed proof over --repo
//	attest         ss-cert/v7 selective-disclosure proof of the timeline
//
// A missing prerequisite is a recorded SKIP, never a silent success, and the
// timeline is always written.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/autopilot"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/logicfuzz"
	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

func cmdAutopilot() {
	var (
		target      string
		repoPath    string
		shieldAdmin string
		specPath    string
		outDir      string
		disclose    string
		replay      int
		timeout     int
	)
	sf := &scanFlags{}
	fs := flag.NewFlagSet("autopilot", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&target, "target", "", "target base URL (required)")
	fs.StringVar(&repoPath, "repo", "", "source repository to patch and attest")
	fs.StringVar(&shieldAdmin, "shield-admin", "", "shield admin base URL (e.g. http://127.0.0.1:8443) for virtual patching")
	fs.StringVar(&specPath, "spec", "", "OpenAPI document for active discovery (fuzz-logic)")
	fs.StringVar(&outDir, "out", "autopilot", "output directory for the timeline and proof")
	fs.StringVar(&disclose, "disclose", "grade", "v7 claims to disclose (comma separated)")
	fs.IntVar(&replay, "replay", 6, "idempotency replay count during discovery")
	fs.IntVar(&timeout, "timeout", 10, "per-request timeout in seconds")
	addScanGateFlags(fs, sf)

	cliux.Parse(fs, os.Args[2:], func() { printAutopilotHelp(fs) }, cliux.Options{
		Command: "autopilot",
		FlagSet: fs,
		Examples: []string{
			"Sift autopilot --target https://bank.example --repo . --spec openapi.yaml --authorized TICKET-42",
			"Sift autopilot --target https://bank.example --repo . --dry-run",
		},
	})
	if strings.TrimSpace(target) == "" {
		scanUsageExit(sf, fmt.Errorf("--target is required\n\nExample: Sift autopilot --target https://bank.example --repo . --dry-run"))
	}
	parsed, err := validateScanTarget(target)
	if err != nil {
		scanUsageExit(sf, err)
	}
	timeoutDur := time.Duration(timeout) * time.Second
	authzOut := enforceAuthz(authz.OpScan, []string{parsed.String()}, os.Args, sf.gate)
	scanWarning("autopilot")
	announceScanScope("autopilot", parsed, sf)

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		fatal(fmt.Errorf("autopilot: create %s: %w", outDir, err))
	}

	var gate interface {
		Do(*http.Request) (*http.Response, error)
	}
	if strings.TrimSpace(specPath) != "" && !sf.dryRun {
		g, err := buildScanGuard(parsed, sf, true, timeoutDur, authzOut.ClassValue)
		if err != nil {
			scanUsageExit(sf, err)
		}
		gate = g
		defer printScanGateStats(g.Stats())
	}

	caps := autopilot.Capabilities{
		Discover:     autopilotDiscover(specPath, parsed.String(), gate, replay, sf.dryRun),
		VirtualPatch: autopilotVirtualPatch(shieldAdmin),
		Remediate:    autopilotRemediate(repoPath, outDir),
		Attest:       autopilotAttest(outDir, disclose),
	}
	loop := autopilot.New(caps, autopilot.Options{DryRun: sf.dryRun})
	tl, runErr := loop.Run(context.Background(), autopilot.Request{Target: parsed.String(), Repo: repoPath})

	renderAutopilotTimeline(os.Stdout, tl)
	data, err := json.MarshalIndent(tl, "", "  ")
	if err != nil {
		fatal(err)
	}
	timelinePath := filepath.Join(outDir, "autopilot-timeline.json")
	if err := os.WriteFile(timelinePath, append(data, '\n'), 0o644); err != nil { // #nosec G306 -- the timeline is a public report
		fatal(fmt.Errorf("autopilot: write timeline: %w", err))
	}
	fmt.Printf("\nTimeline written: %s\n", timelinePath)
	if runErr != nil {
		fatal(runErr)
	}
	if tl.Outcome == "degraded" {
		exitProcess(1)
	}
}

// autopilotDiscover wires fuzz-logic as the discovery engine.
func autopilotDiscover(specPath, target string, gate interface {
	Do(*http.Request) (*http.Response, error)
}, replay int, dryRun bool) func(context.Context, string) ([]autopilot.Finding, error) {
	if strings.TrimSpace(specPath) == "" || gate == nil {
		return nil
	}
	return func(ctx context.Context, _ string) ([]autopilot.Finding, error) {
		raw, err := os.ReadFile(specPath) // #nosec G304 -- operator-selected spec
		if err != nil {
			return nil, fmt.Errorf("read spec: %w", err)
		}
		spec, err := logicfuzz.ParseSpec(raw)
		if err != nil {
			return nil, err
		}
		steps := logicfuzz.BuildSequence(spec)
		if len(steps) == 0 {
			return nil, fmt.Errorf("the spec yields no executable sequence")
		}
		res := logicfuzz.RunSequence(logicfuzz.RunnerConfig{
			BaseURL: target, Steps: steps, Doer: gate, Replay: replay,
			MaxRequests: 240, Timeout: 10 * time.Second,
		})
		out := make([]autopilot.Finding, 0, len(res.Findings))
		for _, f := range res.Findings {
			out = append(out, autopilot.Finding{
				ID: f.ID, Title: f.Title, Severity: f.Severity, URL: f.Location, Confirmed: true,
			})
		}
		return out, nil
	}
}

// autopilotVirtualPatch pushes a ban to shield's admin API. When the finding
// carries no attacker address, the shield forensic receipts supply one: they
// record the client IP, path and rule of every detected attack.
func autopilotVirtualPatch(admin string) func(context.Context, autopilot.Finding) error {
	if strings.TrimSpace(admin) == "" {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(admin), "/")
	return func(ctx context.Context, f autopilot.Finding) error {
		clients, err := patchClients(ctx, base, f)
		if err != nil {
			return err
		}
		var firstErr error
		banned := 0
		for _, c := range clients {
			if err := postShieldBan(ctx, base, c, f.ID); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			banned++
		}
		if banned == 0 {
			return firstErr
		}
		return nil
	}
}

// maxPatchClients bounds how many receipt-derived addresses one finding bans.
const maxPatchClients = 8

// patchClients resolves the addresses to ban: the finding's own client when it
// has one, otherwise every distinct client that left a shield receipt on the
// finding's path (newest receipt first, bounded).
func patchClients(ctx context.Context, base string, f autopilot.Finding) ([]string, error) {
	if c := strings.TrimSpace(f.Client); c != "" {
		return []string{c}, nil
	}
	path, ok := findingPath(f.URL)
	if !ok {
		return nil, fmt.Errorf("finding %s carries no attacker address and no URL to correlate with shield receipts", f.ID)
	}
	receipts, err := shieldReceipts(ctx, base)
	if err != nil {
		return nil, fmt.Errorf("finding %s carries no attacker address and shield receipts are unavailable: %w", f.ID, err)
	}
	seen := map[string]bool{}
	var out []string
	for _, rec := range receipts { // newest first
		c := strings.TrimSpace(rec.Client)
		if c == "" || seen[c] || rec.Path != path {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == maxPatchClients {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("finding %s carries no attacker address and no shield receipt matches %s", f.ID, path)
	}
	return out, nil
}

// shieldReceipt is the part of a forensic receipt the patch needs.
type shieldReceipt struct {
	Client string `json:"client"`
	Path   string `json:"path"`
	Rule   string `json:"rule"`
}

// shieldReceipts reads the sealed receipts from the shield admin API.
func shieldReceipts(ctx context.Context, base string) ([]shieldReceipt, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/shield/receipts?limit=500", nil)
	if err != nil {
		return nil, err
	}
	shieldAdminAuth(req)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("shield admin: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("shield admin: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Receipts []shieldReceipt `json:"receipts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("shield admin: invalid receipts json: %w", err)
	}
	return out.Receipts, nil
}

// postShieldBan bans one client through the shield admin API.
func postShieldBan(ctx context.Context, base, client, findingID string) error {
	payload, err := json.Marshal(map[string]string{"client": client, "rule": "autopilot", "reason": findingID})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/shield/ban", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	shieldAdminAuth(req)
	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("shield admin: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("shield admin: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func shieldAdminAuth(req *http.Request) {
	if token := strings.TrimSpace(os.Getenv("SIFT_SHIELD_ADMIN_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

// findingPath is the path a shield receipt would have recorded for the
// finding's URL. An empty path means the root; an unusable URL reports false.
func findingPath(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if u.Path == "" {
		return "/", true
	}
	return u.Path, true
}

// autopilotRemediate generates the source patch and its signed proof.
func autopilotRemediate(repoPath, outDir string) func(context.Context, []autopilot.Finding) (autopilot.Remediation, error) {
	if strings.TrimSpace(repoPath) == "" {
		return nil
	}
	return func(_ context.Context, _ []autopilot.Finding) (autopilot.Remediation, error) {
		res, err := remediate.Run(remediate.Options{Repo: repoPath})
		if err != nil {
			return autopilot.Remediation{}, err
		}
		var patch strings.Builder
		for i, f := range res.Files {
			patch.WriteString(remediate.UnifiedDiff(res.RelPaths()[i], f.Old, f.New, 3))
		}
		patchPath := filepath.Join(outDir, "remediation.patch")
		if err := os.WriteFile(patchPath, []byte(patch.String()), 0o644); err != nil { // #nosec G306 -- a public patch
			return autopilot.Remediation{}, err
		}
		kp, _, err := attest.LoadOrCreateKeypairPEM(defaultCertificateKeyPath())
		if err != nil {
			return autopilot.Remediation{}, err
		}
		proof, err := remediate.BuildProof(res, patch.String(), kp, remediate.VerifyOptions{})
		if err != nil {
			return autopilot.Remediation{}, err
		}
		if !proof.Verified {
			return autopilot.Remediation{}, fmt.Errorf("the generated patch did not verify")
		}
		if err := remediate.WriteProof(filepath.Join(outDir, "remediation.proof.json"), proof); err != nil {
			return autopilot.Remediation{}, err
		}
		return autopilot.Remediation{Files: len(res.Files), Fixes: len(res.Fixes()), Patch: patchPath}, nil
	}
}

// autopilotAttest issues the ss-cert/v7 proof of the timeline.
func autopilotAttest(outDir, disclose string) func(context.Context, *autopilot.Timeline) (string, error) {
	return func(_ context.Context, tl *autopilot.Timeline) (string, error) {
		claims := []attest.Claim{
			{Name: attest.GradeClaim, Value: autopilotGrade(tl)},
			{Name: "autopilot:target", Value: tl.Target},
			{Name: "autopilot:findings", Value: fmt.Sprintf("%d", tl.Findings)},
			{Name: "autopilot:confirmed", Value: fmt.Sprintf("%d", tl.Confirmed)},
			{Name: "autopilot:patched", Value: fmt.Sprintf("%d", tl.Patched)},
			{Name: "autopilot:remediated", Value: fmt.Sprintf("%d", tl.Remediated)},
		}
		kp, _, err := attest.LoadOrCreateKeypairPEM(defaultCertificateKeyPath())
		if err != nil {
			return "", err
		}
		var patterns []string
		for _, p := range strings.Split(disclose, ",") {
			if p = strings.TrimSpace(p); p != "" {
				patterns = append(patterns, p)
			}
		}
		bundle, err := attest.BuildRedacted(claims, patterns, kp, attest.RedactedOptions{Issuer: "Sift autopilot"})
		if err != nil {
			return "", err
		}
		if err := attest.VerifyRedacted(bundle); err != nil {
			return "", err
		}
		data, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return "", err
		}
		path := filepath.Join(outDir, "autopilot-attestation.json")
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil { // #nosec G306 -- the proof is a public document
			return "", err
		}
		return path, nil
	}
}

// autopilotGrade summarises the timeline: A when every action succeeded,
// B when something was skipped or failed, F when discovery itself failed.
func autopilotGrade(tl *autopilot.Timeline) string {
	failures := 0
	for _, e := range tl.Events {
		if e.Status != "FAIL" {
			continue
		}
		failures++
		if e.Phase == autopilot.PhaseDiscover {
			return "F"
		}
	}
	if failures > 0 {
		return "B"
	}
	return "A"
}

// renderAutopilotTimeline prints the war-room feed.
func renderAutopilotTimeline(w io.Writer, tl *autopilot.Timeline) {
	if tl == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "Autopilot war-room · %s\n", tl.Target)
	if tl.Repo != "" {
		_, _ = fmt.Fprintf(w, "  repo: %s\n", tl.Repo)
	}
	for _, e := range tl.Events {
		extra := ""
		if e.FindingID != "" {
			extra = " " + e.FindingID
		}
		_, _ = fmt.Fprintf(w, "  #%-2d %-14s %-4s %s%s\n", e.Seq, e.Phase, e.Status, e.Detail, extra)
	}
	_, _ = fmt.Fprintf(w, "  OUTCOME: %s (findings %d, confirmed %d, patched %d, remediated %d)\n",
		tl.Outcome, tl.Findings, tl.Confirmed, tl.Patched, tl.Remediated)
	if tl.Attestation != "" {
		_, _ = fmt.Fprintf(w, "  ATTESTATION: %s\n", tl.Attestation)
	}
}

func printAutopilotHelp(fs *flag.FlagSet) {
	fmt.Fprintln(os.Stderr, `Usage: Sift autopilot --target <url> [--repo <path>] [--shield-admin <addr>]

  The closed defense loop: discover -> confirm -> virtual-patch -> remediate
  -> attest. Every action that cannot run is a recorded SKIP with the reason.

  --target string        target base URL (required)
  --repo string          source repository to patch and attest
  --shield-admin string  shield admin base URL for virtual patching
  --spec string          OpenAPI document for active discovery (fuzz-logic)
  --out string           output directory (default "autopilot")
  --disclose string      v7 claims to disclose (default "grade")
  --dry-run              plan the loop without executing any action

  Outputs: autopilot-timeline.json, remediation.patch + proof (with --repo),
  autopilot-attestation.json (ss-cert/v7).`)
	fs.PrintDefaults()
}
