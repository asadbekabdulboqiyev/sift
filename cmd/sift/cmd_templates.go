package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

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
	tmpls, skipped, err := templates.Load(tmplPath)
	for _, sk := range skipped {
		scanWarning("template skipped: " + sk.Error())
	}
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

	startedAt := time.Now().UTC()
	findings, reqErrs := templates.Run(context.Background(), parsed.String(), gate, tmpls)
	duration := time.Since(startedAt)
	st := gate.Stats()
	printScanGateStats(st)

	errStrings := make([]string, 0, len(reqErrs))
	for _, e := range reqErrs {
		errStrings = append(errStrings, e.Error())
	}
	result := templatesResult{
		Target:    parsed.String(),
		Templates: len(tmpls),
		Skipped:   len(skipped),
		Found:     len(findings),
		Findings:  findings,
		Errors:    errStrings,
		StartedAt: startedAt,
		Duration:  duration,
	}
	if err := emitScanJSON(result, sf); err != nil {
		scanRuntimeExit(sf, err)
	}
	if sf.jsonOut {
		return
	}

	printTemplatesHuman(os.Stdout, result, scanScopeLabel(parsed, sf), scanGateNote(st))
}

// templatesResult is the machine-readable result of a templates run. The field
// names are the public --json contract (target, templates, found, findings,
// errors): keep them stable, and make any future addition optional so an
// existing consumer keeps decoding today's shape. started_at and duration use
// the same encodings as a pentest report (RFC3339 time, nanosecond count), so a
// templates run can be certified like one.
type templatesResult struct {
	Target    string                  `json:"target"`
	Templates int                     `json:"templates"`
	Skipped   int                     `json:"skipped,omitempty"`
	Found     int                     `json:"found"`
	Findings  []scanner.Vulnerability `json:"findings"`
	Errors    []string                `json:"errors,omitempty"`
	StartedAt time.Time               `json:"started_at"`
	Duration  time.Duration           `json:"duration"`
}

// templateSeverityOrder is the human reporting order, most urgent first.
// Anything outside it sorts last so a typo in a template cannot hide a real
// finding above a noisier one.
var templateSeverityOrder = []string{"critical", "high", "medium", "low", "info"}

func templateSeverityRank(severity string) int {
	sev := strings.ToLower(strings.TrimSpace(severity))
	for i, want := range templateSeverityOrder {
		if sev == want {
			return i
		}
	}
	return len(templateSeverityOrder)
}

// sortTemplateFindings returns a copy ordered by severity, then template id,
// then URL, so the human view is stable regardless of template file order.
// The JSON output keeps the runner's original order.
func sortTemplateFindings(findings []scanner.Vulnerability) []scanner.Vulnerability {
	sorted := append([]scanner.Vulnerability(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := templateSeverityRank(sorted[i].Severity), templateSeverityRank(sorted[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].URL < sorted[j].URL
	})
	return sorted
}

// templateSeverityCounts buckets findings into the canonical severities and
// returns the count of everything else, so the summary total always adds up.
func templateSeverityCounts(findings []scanner.Vulnerability) (map[string]int, int) {
	counts := make(map[string]int, len(templateSeverityOrder))
	other := 0
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if templateSeverityRank(sev) < len(templateSeverityOrder) {
			counts[sev]++
		} else {
			other++
		}
	}
	return counts, other
}

// templateSummaryLine is the one-line overview an operator reads first: total
// findings, per-severity counts (zeros included so the shape is stable), and
// the error count when a probe failed.
func templateSummaryLine(findings []scanner.Vulnerability, errCount int) string {
	counts, other := templateSeverityCounts(findings)
	line := fmt.Sprintf("  summary: %d finding(s) (critical %d, high %d, medium %d, low %d, info %d",
		len(findings), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
	if other > 0 {
		line += fmt.Sprintf(", other %d", other)
	}
	line += ")"
	if errCount > 0 {
		line += fmt.Sprintf("; %d error(s)", errCount)
	}
	return line
}

// printTemplatesHuman renders the operator-facing view: a one-line summary,
// then one compact block per finding ordered by severity and id. It uses no
// color or terminal control codes, so the same text survives piping to a file.
func printTemplatesHuman(w io.Writer, result templatesResult, scope, gateNote string) {
	_, _ = fmt.Fprintf(w, "templates: %s (%d template(s))\n", result.Target, result.Templates)
	_, _ = fmt.Fprintln(w, templateSummaryLine(result.Findings, len(result.Errors)))
	_, _ = fmt.Fprintf(w, "  scope:   %s\n", scope)
	if gateNote != "" {
		_, _ = fmt.Fprintf(w, "  note:    %s\n", gateNote)
	}
	for _, e := range result.Errors {
		_, _ = fmt.Fprintf(w, "  error:   %s\n", e)
	}
	for _, f := range sortTemplateFindings(result.Findings) {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "INFO"
		}
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = "(no id)"
		}
		title := strings.TrimSpace(f.Title)
		if title == "" {
			title = "(untitled)"
		}
		url := strings.TrimSpace(f.URL)
		if url == "" {
			url = result.Target
		}
		_, _ = fmt.Fprintf(w, "  - [%s] %s (%s) %s\n", sev, id, title, url)

		evidence := strings.TrimSpace(f.Evidence)
		if evidence == "" {
			evidence = "(no evidence)"
		}
		_, _ = fmt.Fprintf(w, "      evidence: %s\n", evidence)
		if poc := strings.TrimSpace(f.PoC); poc != "" {
			_, _ = fmt.Fprintf(w, "      poc:      %s\n", poc)
		}
	}
	if len(result.Findings) == 0 && len(result.Errors) == 0 {
		_, _ = fmt.Fprintln(w, "  no templates matched")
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

  Matcher types: status | word | regex | size | binary | dsl | xpath.
  Extractor types: regex | json | dsl | kval | xpath. Multiple
  matchers combine with condition: and (default) or or; negative inverts
  one matcher; case-insensitive: true folds case for word/regex (needed
  for header-name probes against canonical header casing); part:
  header|body|all scopes word/regex/size to one slice of the response.

  Protocols: http (default), dns (A/AAAA/CNAME/MX/NS/TXT/SRV/PTR), tcp
  (inputs with per-step read sizes, tls) and ssl (certificate and TLS
  metadata as JSON plus DSL variables). Nuclei-format http:, dns:, tcp:
  and ssl: blocks are accepted as well; the other protocols (headless,
  javascript, code, file, dast) and workflows are rejected with a clear
  error.
`)
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, " EXAMPLES\n")
	_, _ = fmt.Fprintf(w, "═══════════════════════════════════════════════════════════════════\n")
	_, _ = fmt.Fprintf(w, "   Sift templates --target https://example.com --templates ./my-templates\n")
	_, _ = fmt.Fprintf(w, "   Sift templates --target https://example.com --templates one.yaml --json\n")
	_, _ = fmt.Fprintf(w, "\n")
}
