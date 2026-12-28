// cmd_remediate.go - `sift remediate <report.json> [--lang ...]`
//
// Reads any Sift report JSON (pentest.json with vulns[], a sealed
// certificate with assessment.findings[], or a bare findings array),
// classifies every finding into an internal/remediate playbook and prints
// the instant virtual patches (Sift Shield / Nginx / Envoy) plus the
// multi-language secure code patches (Go / Java / Node / Python).
//
// --lang narrows the output to one language. The command is offline: it
// never dials the report's target and never needs an authorization gate.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

func cmdRemediate() {
	path, lang, err := parseRemediateArgs(os.Args[2:])
	if err != nil {
		// --help is a successful request, not a usage error.
		if errors.Is(err, flag.ErrHelp) {
			printRemediateUsage()
			return
		}
		fmt.Fprintln(os.Stderr, "remediate:", err)
		printRemediateUsage()
		exitProcess(2)
	}
	if err := remediateReport(path, lang, os.Stdout); err != nil {
		fatal(err)
	}
}

// parseRemediateArgs accepts --lang before or after the report path. Go's
// flag package stops at the first positional argument, so the language flag
// is lifted out and parsed first; the documented order is
// `remediate <report.json> [--lang ...]`.
func parseRemediateArgs(args []string) (string, remediate.Lang, error) {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return "", "", flag.ErrHelp
		}
	}
	var lang string
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&lang, "lang", "", "only this language: go|java|node|python|nginx|envoy|shield")

	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-lang" || a == "--lang":
			flags = append(flags, a)
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		case strings.HasPrefix(a, "-lang=") || strings.HasPrefix(a, "--lang="):
			flags = append(flags, a)
		default:
			positional = append(positional, a)
		}
	}
	if err := fs.Parse(append(flags, positional...)); err != nil {
		return "", "", err
	}
	if fs.NArg() != 1 {
		return "", "", fmt.Errorf("exactly one report.json is required")
	}
	return fs.Arg(0), remediate.Lang(strings.ToLower(strings.TrimSpace(lang))), nil
}

func printRemediateUsage() {
	fmt.Fprintln(os.Stderr, `Usage: Sift remediate <report.json> [--lang go|java|node|python|nginx|envoy|shield]

  report.json  a pentest report (vulns[]), a sealed certificate
               (assessment.findings[]) or a bare findings array
  --lang       print only that language (default: every patch)

Every finding is mapped to an instant virtual patch (Sift Shield, Nginx,
Envoy) and to secure code patches in Go, Java (Spring Boot), Node.js
(Express) and Python (FastAPI). No network access, no authorization gate.`)
}

// remediationInput is one finding extracted from a report.
type remediationInput struct {
	Title       string
	Category    string
	Description string
	Evidence    string
	CWE         string
	Severity    string
	Location    string
}

// knownRemediateLang reports whether lang names an artifact language.
func knownRemediateLang(lang remediate.Lang) bool {
	switch lang {
	case "", remediate.LangShield, remediate.LangNginx, remediate.LangEnvoy,
		remediate.LangGo, remediate.LangJava, remediate.LangNode, remediate.LangPython:
		return true
	}
	return false
}

// remediateReport is the testable core: parse, classify, render.
func remediateReport(path string, lang remediate.Lang, out io.Writer) error {
	if !knownRemediateLang(lang) {
		return fmt.Errorf("unknown --lang %q (use go, java, node, python, nginx, envoy or shield)", lang)
	}
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- the report path is the operator's own CLI argument
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	findings, err := parseRemediationFindings(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(findings) == 0 {
		_, _ = fmt.Fprintf(out, "No findings found in %s.\n", path)
		return nil
	}

	mapped := 0
	_, _ = fmt.Fprintf(out, "Sift remediate · %s · %d finding(s)\n", path, len(findings))
	for _, f := range findings {
		playbooks := playbooksFor(f)
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "INFO"
		}
		_, _ = fmt.Fprintf(out, "\n=== [%s] %s ===\n", sev, firstNonEmpty(f.Title, "(untitled finding)"))
		if f.Location != "" {
			_, _ = fmt.Fprintf(out, "    at %s\n", f.Location)
		}
		if len(playbooks) == 0 {
			_, _ = fmt.Fprintln(out, "    no remediation playbook matched this finding")
			continue
		}
		mapped++
		for _, pb := range playbooks {
			_, _ = fmt.Fprintf(out, "    playbook: %s (%s)\n", pb.Title, pb.Category)
			_, _ = fmt.Fprintf(out, "    %s\n", pb.Summary)
			for _, a := range pb.Artifacts(lang) {
				_, _ = fmt.Fprintf(out, "\n    --- %s · %s ---\n", strings.ToUpper(string(a.Lang)), a.Title)
				for _, line := range strings.Split(strings.TrimRight(a.Code, "\n"), "\n") {
					_, _ = fmt.Fprintf(out, "    %s\n", line)
				}
			}
		}
	}
	_, _ = fmt.Fprintf(out, "\n%d of %d finding(s) mapped to a playbook.\n", mapped, len(findings))
	return nil
}

// playbooksFor classifies one finding and resolves its playbooks.
func playbooksFor(f remediationInput) []remediate.Playbook {
	categories := remediate.Classify(f.Title, f.Category, f.Description, f.Evidence, f.CWE)
	out := make([]remediate.Playbook, 0, len(categories))
	for _, c := range categories {
		if pb, ok := remediate.For(c); ok {
			out = append(out, pb)
		}
	}
	return out
}

// parseRemediationFindings accepts the report shapes Sift emits.
func parseRemediationFindings(data []byte) ([]remediationInput, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("not a JSON report: %w", err)
	}
	if arr, ok := root.([]any); ok {
		return collectRemediationFindings(arr), nil
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object or array")
	}
	var out []remediationInput
	// sift pentest: {"vulns": [...]}
	out = append(out, collectRemediationFindings(asAnyArray(obj["vulns"]))...)
	// sealed certificate: {"assessment": {"findings": [...]}}
	if as, ok := obj["assessment"].(map[string]any); ok {
		out = append(out, collectRemediationFindings(asAnyArray(as["findings"]))...)
	}
	// generic report: {"findings": [...]}
	out = append(out, collectRemediationFindings(asAnyArray(obj["findings"]))...)
	return out, nil
}

func asAnyArray(v any) []any {
	arr, _ := v.([]any)
	return arr
}

func collectRemediationFindings(arr []any) []remediationInput {
	var out []remediationInput
	for _, raw := range arr {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		f := remediationInput{
			Title:       jsonString(m["title"]),
			Category:    jsonString(m["category"]),
			Description: jsonString(m["description"]),
			Evidence:    jsonString(m["evidence"]),
			CWE:         jsonString(m["cwe"]),
			Severity:    jsonString(m["severity"]),
			Location: firstNonEmpty(
				jsonString(m["location"]),
				jsonString(m["url"]),
				jsonString(m["affected_url"]),
			),
		}
		if f.Title == "" && f.Description == "" {
			continue
		}
		out = append(out, f)
	}
	return out
}

func jsonString(v any) string {
	s, _ := v.(string)
	return s
}

// firstNonEmpty returns the first non-empty string.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
