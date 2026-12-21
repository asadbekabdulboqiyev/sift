package main

// cmd_support.go - `Sift support diagnose|bundle` (the CLI face of
// internal/support).

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/support"
)

func cmdSupport() {
	args := os.Args[2:]
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			printSupportUsage()
			return
		}
	}
	sub := "diagnose"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "diagnose":
		supportDiagnose(args)
	case "bundle":
		supportBundle(args)
	case "help", "-h", "--help":
		printSupportUsage()
	default:
		printSupportUsage()
		fatal(fmt.Errorf("support: unknown subcommand %q", sub))
	}
}

func printSupportUsage() {
	fmt.Fprintln(os.Stderr, `Usage: Sift support <diagnose|bundle> [flags]

  Sift support diagnose [--auto-repair] [--json] [--home DIR] [--log FILE]
      Classify operational failures (fd exhaustion, key permission drift,
      stale locks, corrupt state, missing BPF capabilities) and, with
      --auto-repair, safely fix the local ones.

  Sift support bundle [--out FILE] [--home DIR] [--log FILE] [--config FILE]
      Collect a secret-scrubbed, timestamped sift-support-<ts>.tar.gz for a
      support engineer. Every file passes the zero-secret scrubber.`)
}

// supportInputs builds the classifier input from the home, logs and checks.
func supportInputs(home string, logs stringListFlags, checksPath string, now time.Time) (support.Input, error) {
	in, err := support.InspectHome(home, now)
	if err != nil {
		return in, err
	}
	for _, path := range logs {
		raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected log
		if err != nil {
			return in, fmt.Errorf("support: read log %s: %w", path, err)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) > 200 {
			lines = lines[len(lines)-200:]
		}
		in.ErrorLog = append(in.ErrorLog, lines...)
	}
	if strings.TrimSpace(checksPath) != "" {
		raw, err := os.ReadFile(filepath.Clean(checksPath)) // #nosec G304 -- operator-selected checks file
		if err != nil {
			return in, fmt.Errorf("support: read checks %s: %w", checksPath, err)
		}
		if err := json.Unmarshal(raw, &in.Checks); err != nil {
			return in, fmt.Errorf("support: %s is not a JSON array of checks: %w", checksPath, err)
		}
	}
	return in, nil
}

func supportDiagnose(args []string) {
	var (
		autoRepair bool
		asJSON     bool
		home       string
		checks     string
		logs       stringListFlags
	)
	fs := flag.NewFlagSet("support diagnose", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&autoRepair, "auto-repair", false, "safely fix the repairable local findings")
	fs.BoolVar(&asJSON, "json", false, "machine-readable output")
	fs.StringVar(&home, "home", authz.ConfigHome(), "Sift home to inspect")
	fs.StringVar(&checks, "checks", "", "JSON file with sift doctor checks")
	fs.Var(&logs, "log", "error log file to analyse (repeatable)")
	if err := fs.Parse(args); err != nil {
		printSupportUsage()
		fatal(fmt.Errorf("support diagnose: %w", err))
	}
	in, err := supportInputs(home, logs, checks, time.Now().UTC())
	if err != nil {
		fatal(err)
	}
	ds := support.Diagnose(in)
	var repairs []support.RepairOutcome
	if autoRepair {
		repairs = support.AutoRepair(ds)
	}
	if asJSON {
		out, err := json.MarshalIndent(map[string]any{"diagnoses": ds, "repairs": repairs}, "", "  ")
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
		return
	}
	if len(ds) == 0 {
		fmt.Println("support diagnose: no known failure pattern found")
		return
	}
	for _, d := range ds {
		fmt.Printf("[%s] %s (%s)\n", strings.ToUpper(d.Severity), d.Title, d.ID)
		if d.Evidence != "" {
			fmt.Printf("    evidence: %s\n", d.Evidence)
		}
		if d.Advice != "" {
			for _, line := range strings.Split(d.Advice, "\n") {
				fmt.Printf("    %s\n", line)
			}
		}
		if d.Repairable {
			fmt.Println("    auto-repairable")
		}
	}
	for _, r := range repairs {
		status := "repaired"
		if !r.OK {
			status = "FAILED: " + r.Error
		}
		fmt.Printf("  repair %s: %s (%s)\n", r.ID, status, r.Description)
	}
	if !autoRepair {
		for _, d := range ds {
			if d.Repairable {
				fmt.Println("Run with --auto-repair to fix the repairable findings.")
				break
			}
		}
	}
}

func supportBundle(args []string) {
	var (
		out        string
		home       string
		doctorJSON string
		logs       stringListFlags
		configs    stringListFlags
	)
	fs := flag.NewFlagSet("support bundle", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&out, "out", "", "archive path (default sift-support-<timestamp>.tar.gz)")
	fs.StringVar(&home, "home", authz.ConfigHome(), "Sift home to collect")
	fs.StringVar(&doctorJSON, "doctor-json", "", "sift doctor --json output to include")
	fs.Var(&logs, "log", "log file to include (scrubbed, repeatable)")
	fs.Var(&configs, "config", "configuration file to include (scrubbed, repeatable)")
	if err := fs.Parse(args); err != nil {
		printSupportUsage()
		fatal(fmt.Errorf("support bundle: %w", err))
	}
	now := time.Now().UTC()
	if out == "" {
		out = support.BundleFilename(now)
	}
	in, err := supportInputs(home, logs, "", now)
	if err != nil {
		fatal(err)
	}
	var files []support.BundleFile
	for _, c := range configs {
		raw, err := os.ReadFile(filepath.Clean(c)) // #nosec G304 -- operator-selected config
		if err != nil {
			fatal(fmt.Errorf("support bundle: read %s: %w", c, err))
		}
		files = append(files, support.BundleFile{Name: "config/" + filepath.Base(c), Content: raw})
	}
	if doctorJSON != "" {
		raw, err := os.ReadFile(filepath.Clean(doctorJSON)) // #nosec G304 -- operator-selected file
		if err != nil {
			fatal(fmt.Errorf("support bundle: read %s: %w", doctorJSON, err))
		}
		files = append(files, support.BundleFile{Name: "doctor.json", Content: raw})
	}
	diag, err := json.MarshalIndent(support.Diagnose(in), "", "  ")
	if err != nil {
		fatal(err)
	}
	files = append(files, support.BundleFile{Name: "diagnostics.json", Content: diag})
	for _, path := range logs {
		raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected log
		if err != nil {
			fatal(fmt.Errorf("support bundle: read %s: %w", path, err))
		}
		if len(raw) > 1<<20 {
			raw = raw[len(raw)-(1<<20):]
		}
		files = append(files, support.BundleFile{Name: "logs/" + filepath.Base(path), Content: raw})
	}

	var buf bytes.Buffer
	manifest, err := support.WriteBundle(&buf, support.BundleInput{Now: now, System: support.System(), Files: files})
	if err != nil {
		fatal(fmt.Errorf("support bundle: %w", err))
	}
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		fatal(fmt.Errorf("support bundle: write %s: %w", out, err))
	}
	fmt.Printf("Support bundle written: %s (%d bytes, %d redaction(s), %d file(s))\n", out, buf.Len(), manifest.Redactions, len(manifest.Files))
	fmt.Println("It contains no secrets: every file passed the zero-secret scrubber.")
}
