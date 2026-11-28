package main

// cmd_baseline.go — CLI for signed baselines and CI drift gates.
//
// The command is intentionally thin: all snapshot, signature, storage and
// threshold logic lives in internal/baseline. This file parses flags, maps
// outcomes to exit codes and prints the verdict.
//
// Exit codes:
//
//	0  PASS, WARN, or a read-only command succeeded
//	1  FAIL (threshold breach, invalid baseline signature, strict-mode warning)
//	2  usage error or infrastructure error (missing file, bad flag, no store)
//
// The exit hook is called exactly once, at the end of cmdBaseline. Helper
// functions return codes instead of exiting so deferred work still runs.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/baseline"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

func cmdBaseline() {
	code := runBaseline(baselineArgs(os.Args), os.Stdout, os.Stderr)
	if code != 0 {
		exitProcess(code)
	}
}

// baselineArgs accepts both dispatch shapes: main.go can hand the command the
// full argv (`Sift baseline save ...`) or a reshaped argv (`Sift save ...`).
// Tests use the latter, production uses the former.
func baselineArgs(argv []string) []string {
	if len(argv) <= 1 {
		return nil
	}
	if argv[1] == "baseline" {
		return argv[2:]
	}
	return argv[1:]
}

// runBaseline dispatches the subcommands and returns the process exit code.
func runBaseline(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		baselineUsage(errOut)
		return 2
	}
	switch args[0] {
	case "save":
		return baselineSave(args[1:], out, errOut)
	case "check":
		return baselineCheck(args[1:], out, errOut)
	case "list", "ls":
		return baselineList(args[1:], out, errOut)
	case "verify":
		return baselineVerify(args[1:], out, errOut)
	case "help", "-h", "--help":
		baselineUsage(out)
		return 0
	default:
		_, _ = fmt.Fprintf(errOut, "baseline: unknown subcommand %q\n\n", args[0])
		baselineUsage(errOut)
		return 2
	}
}

// baselineSave signs a report snapshot and stores it under --name.
func baselineSave(args []string, out, errOut io.Writer) int {
	fs := newBaselineFlagSet("baseline save")
	name := fs.String("name", "", "baseline name (required; letters, digits, '.', '_', '-')")
	reportPath := fs.String("report", "", "path to the load-test report JSON (required)")
	keyPath := fs.String("key", "", "PEM signing key (default: <SIFT_HOME or ~/.sift>/baseline-key.pem)")

	if code, done := parseBaselineFlags(fs, args, out, errOut); done {
		return code
	}
	if fs.NArg() > 0 || strings.TrimSpace(*name) == "" || strings.TrimSpace(*reportPath) == "" {
		baselineUsage(errOut)
		return 2
	}
	if err := baseline.ValidateName(*name); err != nil {
		return baselineCLIError(errOut, err)
	}

	r, err := report.LoadReport(strings.TrimSpace(*reportPath))
	if err != nil {
		return baselineCLIError(errOut, err)
	}
	env := &baseline.Envelope{Snapshot: baseline.FromReport(r)}

	key := strings.TrimSpace(*keyPath)
	if key == "" {
		key = baselineKeyPath()
	}
	kp, created, err := attest.LoadOrCreateKeypairPEM(key)
	if err != nil {
		return baselineCLIError(errOut, err)
	}
	if err := baseline.Sign(env, kp); err != nil {
		return baselineCLIError(errOut, err)
	}
	store := baseline.NewStore(baselineStoreDir())
	if err := store.Save(*name, env); err != nil {
		return baselineCLIError(errOut, err)
	}

	_, _ = fmt.Fprintf(out, "saved %s (digest=%s)\n", *name, env.Snapshot.ReportDigest)
	if created {
		_, _ = fmt.Fprintf(errOut, "note: generated signing key at %s\n", key)
	}
	return 0
}

// baselineCheck compares a report with a saved baseline and returns a CI gate.
func baselineCheck(args []string, out, errOut io.Writer) int {
	fs := newBaselineFlagSet("baseline check")
	reportPath := fs.String("report", "", "path to the current report JSON (required)")
	name := fs.String("name", "", "baseline name (default: most recently saved)")
	keyPath := fs.String("key", "", "pin the signer public key (PEM); mismatch is FAIL")
	strict := fs.Bool("strict", false, "treat WARN as FAIL (exit 1)")
	defaults := baseline.DefaultThresholds()
	maxP95 := fs.Float64("max-p95-pct", defaults.MaxP95IncreasePct, "maximum p95 increase in percent")
	maxP99 := fs.Float64("max-p99-pct", defaults.MaxP99IncreasePct, "maximum p99 increase in percent")
	maxErr := fs.Float64("max-error-pct", defaults.MaxErrorRateAbsPct, "maximum absolute error-rate increase in percentage points")
	minRPS := fs.Float64("min-rps-pct", defaults.MinRPSDropPct, "maximum RPS drop in percent")

	if code, done := parseBaselineFlags(fs, args, out, errOut); done {
		return code
	}
	if fs.NArg() > 0 || strings.TrimSpace(*reportPath) == "" {
		baselineUsage(errOut)
		return 2
	}
	// flag.Float64 accepts NaN and Inf. Either would make classify() fall
	// through to PASS, silently disabling the CI gate.
	limits := []struct {
		name  string
		value float64
	}{
		{"max-p95-pct", *maxP95},
		{"max-p99-pct", *maxP99},
		{"max-error-pct", *maxErr},
		{"min-rps-pct", *minRPS},
	}
	for _, limit := range limits {
		if math.IsNaN(limit.value) || math.IsInf(limit.value, 0) {
			_, _ = fmt.Fprintf(errOut, "baseline: --%s must be a finite number\n", limit.name)
			return 2
		}
		if limit.value < 0 {
			_, _ = fmt.Fprintln(errOut, "baseline: threshold flags cannot be negative")
			return 2
		}
	}
	keyProvided := baselineFlagProvided(fs, "key")
	if keyProvided && strings.TrimSpace(*keyPath) == "" {
		_, _ = fmt.Fprintln(errOut, "baseline: --key cannot be empty; omit the flag to disable pinning")
		return 2
	}

	current, err := report.LoadReport(strings.TrimSpace(*reportPath))
	if err != nil {
		return baselineCLIError(errOut, err)
	}
	store := baseline.NewStore(baselineStoreDir())
	selected := strings.TrimSpace(*name)
	if selected == "" {
		selected, err = store.Latest()
		if err != nil {
			return baselineCLIError(errOut, err)
		}
	}
	env, err := store.Load(selected)
	if err != nil {
		if baselineIntegrityFailure(err) {
			_, _ = fmt.Fprint(out, baseline.RenderVerdict(baseline.Verdict{
				Status:         baseline.StatusFail,
				SignatureLabel: baselineIntegrityLabel(err),
				Baseline:       baseline.Snapshot{Name: selected},
				Reasons:        []string{fmt.Sprintf("baseline integrity check failed: %v", err)},
			}))
			return 1
		}
		return baselineCLIError(errOut, err)
	}

	if !keyProvided {
		_, _ = fmt.Fprintln(errOut, "baseline: warning: signer is not pinned; use --key <pem> to bind CI to a trusted key")
	} else {
		pinned, err := pinnedBaselineKeyHex(strings.TrimSpace(*keyPath))
		if err != nil {
			return baselineCLIError(errOut, err)
		}
		if !strings.EqualFold(env.PublicKeyHex, pinned) {
			// The signature itself is valid; only the signer identity is wrong.
			// Report that accurately instead of claiming an invalid signature.
			_, _ = fmt.Fprint(out, baseline.RenderVerdict(baseline.Verdict{
				Status:    baseline.StatusFail,
				Signed:    true,
				Baseline:  env.Snapshot,
				SignerKey: env.PublicKeyHex,
				Reasons: []string{fmt.Sprintf(
					"baseline signer %s does not match pinned key %s",
					baseline.ShortDigest(env.PublicKeyHex), baseline.ShortDigest(pinned))},
			}))
			return 1
		}
	}

	th := baseline.DefaultThresholds()
	th.MaxP95IncreasePct = *maxP95
	th.MaxP99IncreasePct = *maxP99
	th.MaxErrorRateAbsPct = *maxErr
	th.MinRPSDropPct = *minRPS
	v := baseline.Check(current, env, th)
	if *strict && v.Status == baseline.StatusWarn {
		v.Status = baseline.StatusFail
		v.Reasons = append(v.Reasons, "strict mode: warnings are CI failures")
	}
	_, _ = fmt.Fprint(out, baseline.RenderVerdict(v))
	if v.Status == baseline.StatusFail {
		return 1
	}
	return 0
}

// baselineList prints saved names, digest prefixes and creation dates.
func baselineList(args []string, out, errOut io.Writer) int {
	fs := newBaselineFlagSet("baseline list")
	if code, done := parseBaselineFlags(fs, args, out, errOut); done {
		return code
	}
	if fs.NArg() > 0 {
		baselineUsage(errOut)
		return 2
	}
	store := baseline.NewStore(baselineStoreDir())
	names, err := store.List()
	if err != nil {
		return baselineCLIError(errOut, err)
	}
	if len(names) == 0 {
		_, _ = fmt.Fprintln(out, "no baselines saved")
		return 0
	}
	invalid := 0
	for _, name := range names {
		env, err := store.Load(name)
		if err != nil {
			_, _ = fmt.Fprintf(out, "%s\t%s: %v\n", name, baselineIntegrityLabel(err), err)
			invalid++
			continue
		}
		_, _ = fmt.Fprintf(out, "%s\t%s\t%s\n", name,
			baseline.ShortDigest(env.Snapshot.ReportDigest),
			env.Snapshot.CreatedAt.Format("2006-01-02"))
	}
	if invalid > 0 {
		_, _ = fmt.Fprintf(errOut, "baseline: %d invalid baseline(s) in store\n", invalid)
		return 1
	}
	return 0
}

// baselineVerify checks only the signature and integrity of one baseline.
func baselineVerify(args []string, out, errOut io.Writer) int {
	fs := newBaselineFlagSet("baseline verify")
	name := fs.String("name", "", "baseline name (required)")
	keyPath := fs.String("key", "", "pin the signer public key (PEM); mismatch fails verification")
	if code, done := parseBaselineFlags(fs, args, out, errOut); done {
		return code
	}
	if fs.NArg() > 0 || strings.TrimSpace(*name) == "" {
		baselineUsage(errOut)
		return 2
	}
	keyProvided := baselineFlagProvided(fs, "key")
	if keyProvided && strings.TrimSpace(*keyPath) == "" {
		_, _ = fmt.Fprintln(errOut, "baseline: --key cannot be empty; omit the flag to disable pinning")
		return 2
	}
	env, err := baseline.NewStore(baselineStoreDir()).Load(*name)
	if err != nil {
		if baselineIntegrityFailure(err) {
			_, _ = fmt.Fprintf(out, "%s %s: %v\n", baselineIntegrityLabel(err), *name, err)
			return 1
		}
		return baselineCLIError(errOut, err)
	}
	if keyProvided {
		pinned, err := pinnedBaselineKeyHex(strings.TrimSpace(*keyPath))
		if err != nil {
			return baselineCLIError(errOut, err)
		}
		if !strings.EqualFold(env.PublicKeyHex, pinned) {
			// Identity failure, not integrity failure: the signature verified.
			_, _ = fmt.Fprintf(out, "FAIL %s: signer %s does not match pinned key %s (signature is valid)\n", *name,
				baseline.ShortDigest(env.PublicKeyHex), baseline.ShortDigest(pinned))
			return 1
		}
	}
	_, _ = fmt.Fprintf(out, "OK %s (digest=%s, signer=%s)\n", *name,
		baseline.ShortDigest(env.Snapshot.ReportDigest), baseline.ShortDigest(env.PublicKeyHex))
	return 0
}

// newBaselineFlagSet suppresses Go's raw flag output; errors are rendered by
// parseBaselineFlags together with the command usage.
func newBaselineFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// baselineFlagProvided reports whether an explicit flag was set, so an empty
// --key cannot silently disable signer pinning.
func baselineFlagProvided(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// parseBaselineFlags returns (code, true) when the caller must stop.
func parseBaselineFlags(fs *flag.FlagSet, args []string, out, errOut io.Writer) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			baselineUsage(out)
			return 0, true
		}
		_, _ = fmt.Fprintf(errOut, "baseline: %v\n", err)
		baselineUsage(errOut)
		return 2, true
	}
	return 0, false
}

func baselineCLIError(w io.Writer, err error) int {
	_, _ = fmt.Fprintf(w, "baseline: %v\n", err)
	return 2
}

// baselineIntegrityLabel separates a broken signature from a broken wire
// format. Both fail closed, but only one of them implicates cryptography.
func baselineIntegrityLabel(err error) string {
	if errors.Is(err, baseline.ErrMalformedBaseline) {
		return "MALFORMED"
	}
	return "INVALID"
}

func baselineIntegrityFailure(err error) bool {
	return errors.Is(err, baseline.ErrInvalidSignature) ||
		errors.Is(err, baseline.ErrMalformedBaseline)
}

// pinnedBaselineKeyHex accepts either a public-key PEM or a full keypair PEM,
// so an operator can pin with the same file used to sign.
func pinnedBaselineKeyHex(path string) (string, error) {
	pub, err := attest.LoadPublicKeyPEM(path)
	if err == nil {
		return attest.PublicKeyHex(pub), nil
	}
	kp, keyErr := attest.LoadKeypairPEM(path)
	if keyErr == nil {
		return attest.PublicKeyHex(kp.Public), nil
	}
	return "", fmt.Errorf("load pinning key %s: public key: %v; keypair: %w", path, err, keyErr)
}

// baselineHome resolves the state directory. SIFT_HOME isolates tests and CI;
// otherwise state lives under ~/.sift.
func baselineHome() string {
	if d := strings.TrimSpace(os.Getenv("SIFT_HOME")); d != "" {
		return d
	}
	if d, err := os.UserHomeDir(); err == nil && d != "" {
		return filepath.Join(d, ".sift")
	}
	return ".sift"
}

func baselineStoreDir() string {
	return filepath.Join(baselineHome(), "baselines")
}

func baselineKeyPath() string {
	return filepath.Join(baselineHome(), "baseline-key.pem")
}

func baselineUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: Sift baseline <subcommand> [flags]

Subcommands:
  save    Sign and store a report snapshot as a golden baseline
  check   Compare a report with a baseline and gate CI on the drift
  list    List saved baselines (name, digest prefix, date)
  verify  Verify one baseline's signature and integrity

Examples:
  Sift baseline save --name golden --report reports/run.json
  Sift baseline check --report reports/candidate.json --name golden
  Sift baseline check --report reports/candidate.json --max-p95-pct 5 --strict
  Sift baseline verify --name golden

Exit codes: 0 PASS/WARN, 1 FAIL, 2 usage or I/O error.

Flags:
  save    --name <name> --report <path> [--key <pem>]
  check   --report <path> [--name <name>] [--key <pem>]
          [--max-p95-pct N] [--max-p99-pct N] [--max-error-pct N]
          [--min-rps-pct N] [--strict]
  verify  --name <name> [--key <pem>]
`)
}
