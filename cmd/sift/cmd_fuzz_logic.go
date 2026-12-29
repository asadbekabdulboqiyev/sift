package main

// cmd_fuzz_logic.go - `Sift fuzz-logic --spec <openapi.yaml> --target <url>`
//
// The CLI face of the stateful fintech business-logic fuzzer: parse the spec,
// build the auth -> setup -> financial sequence, then execute it (and the
// arithmetic/replay/cross-account mutators) against the target through the
// same authorization gate every probe-sending scanner uses. Findings are
// emitted as the standard internal/finding records, so they flow into the
// same audit/report pipeline as the rest of Sift's output.

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/logicfuzz"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

func cmdFuzzLogic() {
	var (
		specPath    string
		target      string
		replay      int
		timeout     int
		maxRequests int
	)
	sf := &scanFlags{}

	fs := flag.NewFlagSet("fuzz-logic", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&specPath, "spec", "", "OpenAPI 3.0 / Swagger 2 document (JSON or YAML)")
	fs.StringVar(&target, "target", "", "target base URL (default: the spec's server)")
	fs.IntVar(&replay, "replay", 6, "concurrent identical requests in the idempotency test")
	fs.IntVar(&timeout, "timeout", 10, "per-request timeout in seconds")
	fs.IntVar(&maxRequests, "max-requests", 240, "hard cap on requests the runner sends")
	addScanGateFlags(fs, sf)

	cliux.Parse(fs, os.Args[2:], func() { printFuzzLogicHelp(fs) }, cliux.Options{
		Command: "fuzz-logic",
		FlagSet: fs,
		Examples: []string{
			"Sift fuzz-logic --spec openapi.yaml --target https://bank.example --authorized TICKET-42",
			"Sift fuzz-logic --spec openapi.json --target https://bank.example --dry-run",
		},
	})

	if strings.TrimSpace(specPath) == "" {
		scanUsageExit(sf, fmt.Errorf("--spec is required\n\nExample: Sift fuzz-logic --spec openapi.yaml --target https://bank.example --authorized TICKET-42"))
	}
	if replay < 2 || replay > 32 {
		scanUsageExit(sf, fmt.Errorf("--replay must be between 2 and 32, got %d", replay))
	}
	if timeout <= 0 {
		scanUsageExit(sf, fmt.Errorf("--timeout must be positive, got %d", timeout))
	}
	if maxRequests <= 0 {
		scanUsageExit(sf, fmt.Errorf("--max-requests must be positive, got %d", maxRequests))
	}

	raw, err := os.ReadFile(specPath) // #nosec G304 -- the spec path is the operator's own CLI argument
	if err != nil {
		scanUsageExit(sf, fmt.Errorf("read %s: %w", specPath, err))
	}
	spec, err := logicfuzz.ParseSpec(raw)
	if err != nil {
		scanUsageExit(sf, fmt.Errorf("%s: %w", specPath, err))
	}
	steps := logicfuzz.BuildSequence(spec)
	if len(steps) == 0 {
		scanUsageExit(sf, fmt.Errorf("%s: no executable sequence (need auth/setup/financial operations)", specPath))
	}
	if strings.TrimSpace(target) == "" {
		target = spec.Server
	}
	parsed, err := validateScanTarget(target)
	if err != nil {
		scanUsageExit(sf, err)
	}
	timeoutDur := time.Duration(timeout) * time.Second

	// Authorization gate: the same decision path as fuzz/pentest, recorded
	// before a single byte is sent.
	authzOut := enforceAuthz(authz.OpScan, []string{parsed.String()}, os.Args, sf.gate)
	scanWarning("fuzz-logic")
	announceScanScope("fuzz-logic", parsed, sf)

	fmt.Fprintf(os.Stderr, "spec: %s (%s) · %d operation(s) · sequence %d step(s), %d financial\n",
		firstNonEmpty(spec.Title, specPath), spec.Version, len(spec.Operations), len(steps), len(logicfuzz.FinancialSteps(steps)))
	for _, step := range steps {
		fmt.Fprintf(os.Stderr, "  %d. [%s] %s %s\n", step.Index+1, step.Operation.Class, step.Operation.Method, step.Operation.Path)
	}

	if sf.dryRun {
		fmt.Println("dry-run: the sequence above would be executed; nothing was sent")
		return
	}

	gate, err := buildScanGuard(parsed, sf, true, timeoutDur, authzOut.ClassValue)
	if err != nil {
		scanUsageExit(sf, err)
	}

	result := logicfuzz.RunSequence(logicfuzz.RunnerConfig{
		BaseURL:     parsed.String(),
		Steps:       steps,
		Doer:        gate,
		Timeout:     timeoutDur,
		Replay:      replay,
		MaxRequests: maxRequests,
		Log:         os.Stderr,
	})
	st := gate.Stats()
	printScanGateStats(st)

	if err := emitScanJSON(result, sf); err != nil {
		scanRuntimeExit(sf, err)
	}
	if sf.jsonOut || sf.outputJSON != "" {
		return
	}

	fmt.Printf("fuzz-logic: %s\n", result.BaseURL)
	fmt.Printf("  steps:     %d (%d executed)\n", result.Steps, result.Executed)
	fmt.Printf("  requests:  %d\n", result.Requests)
	fmt.Printf("  findings:  %d\n", len(result.Findings))
	for _, skip := range result.Skipped {
		fmt.Printf("  skipped:   %s\n", shared.LogSafe(skip))
	}
	for _, f := range result.Findings {
		fmt.Printf("  - [%s] %s (%s) %s\n     %s\n", strings.ToUpper(f.Severity), f.Title, f.CWE, f.Location, f.Evidence)
	}
	if len(result.Findings) == 0 {
		fmt.Println("  no business-logic flaw detected by the deterministic mutators")
	}
}

func printFuzzLogicHelp(fs *flag.FlagSet) {
	fmt.Fprintln(os.Stderr, `Usage: Sift fuzz-logic --spec <openapi.yaml> --target <url> [--authorized TICKET]

  Parses an OpenAPI 3.0 / Swagger 2 document, builds the auth -> setup ->
  financial sequence and attacks the financial action with deterministic
  mutators: arithmetic boundaries, idempotency replay, cross-account
  parameter pollution and state-machine skipping.

  --spec string        OpenAPI 3.0 / Swagger 2 document (JSON or YAML)
  --target string      target base URL (default: the spec's server)
  --replay int         concurrent identical requests in the idempotency test (default 6)
  --max-requests int   hard cap on requests (default 240)
  --dry-run            print the sequence and send nothing
  --output-json path   write the findings as JSON
  --authorized TICKET  authorization reference recorded by an approver

  Findings are standard Sift finding records (source "logicfuzz"), so they
  feed the same audit/report pipeline as the rest of the scanners.`)
	fs.PrintDefaults()
}
