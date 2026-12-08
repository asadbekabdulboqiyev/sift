package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/templates"
)

// cmd_templates.go implements `Sift templates`: run operator-supplied
// Nuclei-style YAML detection templates against a target through the same
// authorization gate as every other probe (OpScan, recorded decision,
// dial-time class check). Templates are data, not code — reviewable and
// shareable — but they still only ever send what the gate allows.
func cmdTemplates() {
	var target, tmplPath string
	sf := &scanFlags{}

	fs := flag.NewFlagSet("templates", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&target, "target", "", "target URL (required), e.g. https://example.com")
	fs.StringVar(&tmplPath, "templates", "", "template file or directory of .yaml/.yml templates (required)")
	addScanGateFlags(fs, sf)

	cliux.Parse(fs, os.Args[2:], func() { printTemplatesHelp(fs) }, cliux.Options{
		Command: "templates",
		FlagSet: fs,
		Examples: []string{
			"Sift templates --target https://example.com --templates ./my-templates",
		},
	})

	if target == "" {
		scanUsageExit(sf, fmt.Errorf("--target is required\n\nExample: Sift templates --target https://example.com --templates ./my-templates"))
	}
	if tmplPath == "" {
		scanUsageExit(sf, fmt.Errorf("--templates is required\n\nExample: Sift templates --target https://example.com --templates ./my-templates"))
	}
	parsed, err := validateScanTarget(target)
	if err != nil {
		scanUsageExit(sf, err)
	}
	tmpls, err := templates.Load(tmplPath)
	if err != nil {
		scanUsageExit(sf, err)
	}

	authzOut := enforceAuthz(authz.OpScan, []string{parsed.String()}, os.Args, sf.gate)

	scanWarning("templates")
	announceScanScope("templates", parsed, sf)

	gate, err := buildScanGuard(parsed, sf, false, scanner.DefaultTimeout, authzOut.ClassValue)
	if err != nil {
		scanUsageExit(sf, err)
	}

	findings, reqErrs := templates.Run(context.Background(), parsed.String(), gate, tmpls)
	st := gate.Stats()
	printScanGateStats(st)

	errStrings := make([]string, 0, len(reqErrs))
	for _, e := range reqErrs {
		errStrings = append(errStrings, e.Error())
	}
	result := struct {
		Target    string                  `json:"target"`
		Templates int                     `json:"templates"`
		Found     int                     `json:"found"`
		Findings  []scanner.Vulnerability `json:"findings"`
		Errors    []string                `json:"errors,omitempty"`
	}{
		Target:    parsed.String(),
		Templates: len(tmpls),
		Found:     len(findings),
		Findings:  findings,
		Errors:    errStrings,
	}
	if err := emitScanJSON(result, sf); err != nil {
		scanRuntimeExit(sf, err)
	}
	if sf.jsonOut {
		return
	}

	fmt.Printf("templates: %s (%d template(s))\n", result.Target, len(tmpls))
	fmt.Printf("  found:  %d\n", len(findings))
	fmt.Printf("  scope:  %s\n", scanScopeLabel(parsed, sf))
	if note := scanGateNote(st); note != "" {
		fmt.Printf("  note:   %s\n", note)
	}
	for _, e := range reqErrs {
		fmt.Printf("  error:  %v\n", e)
	}
	for _, f := range findings {
		fmt.Printf("  - [%s] %s (%s) template=%s\n", strings.ToUpper(f.Severity), f.Title, f.URL, f.ID)
	}
	if len(findings) == 0 && len(reqErrs) == 0 {
		fmt.Println("  no templates matched")
	}
}

// printTemplatesHelp renders `Sift templates --help`.
func printTemplatesHelp(fs *flag.FlagSet) {
	w := os.Stderr
	_, _ = fmt.Fprintf(w, "\n Sift templates — YAML detection-template runner\n\n")
	_, _ = fmt.Fprintf(w, " USAGE\n")
	_, _ = fmt.Fprintf(w, "   Sift templates --target https://example.com --templates ./my-templates [flags]\n\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " FLAGS\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	cliux.PrintFlagList(w, fs)
	_, _ = fmt.Fprintf(w, "\n═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " TEMPLATE FORMAT\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, `
  id: example-missing-hsts                (unique, lowercase/digits/-/_)
  info: {name: Missing HSTS, severity: low, cwe: CWE-693}
  requests:
    - path: /health
      matchers:
        - type: word
          words: ["strict-transport-security"]
          negative: true                  # fires when the header is absent

    - protocol: dns                       # or: tcp
      path: "{{FQDN}}"
      dns-type: TXT

  Matcher types: status | word | regex | size | binary | dsl. Multiple
  matchers combine with condition: and (default) or or; negative inverts
  one matcher; case-insensitive: true folds case for word/regex (needed
  for header-name probes against canonical header casing); part:
  header|body|all scopes word/regex/size to one slice of the response.

  Protocols: http (default), dns (A/AAAA/CNAME/MX/NS/TXT/SRV/PTR), tcp
  (inputs with per-step read sizes, tls) and ssl (certificate and TLS
  metadata as JSON plus DSL variables). Nuclei-format http:, dns:, tcp:
  and ssl: blocks are accepted as well; xpath extractors and the other
  protocols are rejected with a clear error.
`)
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " EXAMPLES\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, "   Sift templates --target https://example.com --templates ./my-templates\n")
	_, _ = fmt.Fprintf(w, "   Sift templates --target https://example.com --templates one.yaml --json\n")
	_, _ = fmt.Fprintf(w, "\n")
}
