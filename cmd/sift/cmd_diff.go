package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
)

type diffOptions struct {
	format           string
	failOnRegression bool
	thresholdPct     float64
}

type certDiff struct {
	OldFile     string            `json:"old_file"`
	NewFile     string            `json:"new_file"`
	Old         diffCertSummary   `json:"old"`
	New         diffCertSummary   `json:"new"`
	Assurance   assuranceDiff     `json:"assurance"`
	Findings    findingsDiff      `json:"findings"`
	Performance performanceDiff   `json:"performance"`
	Regression  regressionSummary `json:"regression"`
}

type diffCertSummary struct {
	Target    string `json:"target"`
	Grade     string `json:"grade"`
	RiskScore int    `json:"risk_score"`
}

type assuranceDiff struct {
	OldGrade     string `json:"old_grade"`
	NewGrade     string `json:"new_grade"`
	OldRiskScore int    `json:"old_risk_score"`
	NewRiskScore int    `json:"new_risk_score"`
	RiskDelta    int    `json:"risk_delta"` // new-old (negative is better)
	Transition   string `json:"transition"`
}

type findingRef struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Endpoint string `json:"endpoint,omitempty"`
}

type findingsDiff struct {
	New             []findingRef `json:"new"`
	Fixed           []findingRef `json:"fixed"`
	Unchanged       []findingRef `json:"unchanged"`
	NewCriticalHigh int          `json:"new_critical_high"`
}

type metricDelta struct {
	Old       *float64 `json:"old_ms,omitempty"`
	New       *float64 `json:"new_ms,omitempty"`
	Delta     *float64 `json:"delta_ms,omitempty"`
	DeltaPct  *float64 `json:"delta_pct,omitempty"`
	Available bool     `json:"available"`
}

type rateMetricDelta struct {
	Old       *float64 `json:"old,omitempty"`
	New       *float64 `json:"new,omitempty"`
	Delta     *float64 `json:"delta,omitempty"`
	DeltaPct  *float64 `json:"delta_pct,omitempty"`
	Unit      string   `json:"unit,omitempty"`
	Available bool     `json:"available"`
}

type performanceDiff struct {
	ThroughputRPS rateMetricDelta `json:"throughput_rps"`
	LatencyP95MS  metricDelta     `json:"latency_p95_ms"`
	LatencyP99MS  metricDelta     `json:"latency_p99_ms"`
	ErrorRatePct  rateMetricDelta `json:"error_rate_pct"`
}

type regressionSummary struct {
	HasRegression bool     `json:"has_regression"`
	Reasons       []string `json:"reasons,omitempty"`
}

func cmdDiff() {
	opts := diffOptions{format: "table", thresholdPct: 0}
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&opts.format, "format", "table", "output format: table or json")
	fs.BoolVar(&opts.failOnRegression, "fail-on-regression", false, "exit 1 if new Critical/High findings appear or p99/error-rate regresses beyond threshold")
	fs.Float64Var(&opts.thresholdPct, "regress-threshold-pct", 0, "allowed regression percentage for p99/error-rate before --fail-on-regression triggers")
	cliux.Parse(fs, os.Args[2:], func() { printDiffHelp(fs) }, cliux.Options{
		Command: "diff",
		FlagSet: fs,
		Examples: []string{
			"sift diff old-cert.json new-cert.json",
			"sift diff old-cert.json new-cert.json --format json --fail-on-regression",
		},
	})
	args := fs.Args()
	if len(args) != 2 {
		fatal(fmt.Errorf("diff: expected 2 certificate files: sift diff <old-cert.json> <new-cert.json>"))
	}
	if opts.format != "table" && opts.format != "json" {
		fatal(fmt.Errorf("diff: unsupported --format %q (use table or json)", opts.format))
	}
	if math.IsNaN(opts.thresholdPct) || math.IsInf(opts.thresholdPct, 0) || opts.thresholdPct < 0 {
		fatal(fmt.Errorf("diff: --regress-threshold-pct must be a finite non-negative number"))
	}

	oldCert, err := loadAndVerifyCertFile(args[0])
	if err != nil {
		fatal(fmt.Errorf("diff: old certificate: %w", err))
	}
	newCert, err := loadAndVerifyCertFile(args[1])
	if err != nil {
		fatal(fmt.Errorf("diff: new certificate: %w", err))
	}
	d := computeCertDiff(args[0], args[1], oldCert, newCert, opts.thresholdPct)

	if opts.format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(d); err != nil {
			fatal(err)
		}
	} else {
		renderCertDiffTable(os.Stdout, d)
	}

	if opts.failOnRegression && d.Regression.HasRegression {
		os.Exit(1)
	}
}

func printDiffHelp(fs *flag.FlagSet) {
	out := os.Stdout
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Usage:")
	_, _ = fmt.Fprintln(out, "  sift diff <old-cert.json> <new-cert.json> [flags]")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Description:")
	_, _ = fmt.Fprintln(out, "  Compare two ss-cert artifacts and report security/performance regressions.")
	_, _ = fmt.Fprintln(out, "  Both certificates are cryptographically verified before diffing (fail-closed).")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Flags:")
	cliux.PrintFlagList(out, fs)
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Examples:")
	_, _ = fmt.Fprintln(out, "  sift diff old-cert.json new-cert.json")
	_, _ = fmt.Fprintln(out, "  sift diff old-cert.json new-cert.json --format json --fail-on-regression")
}

func loadAndVerifyCertFile(path string) (*certificate.Certificate, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is an explicit user-provided CLI argument
	if err != nil {
		return nil, err
	}
	cert, err := certificate.VerifyBytes(b)
	if err != nil {
		return nil, fmt.Errorf("integrity verification failed: %w", err)
	}
	return cert, nil
}

func computeCertDiff(oldPath, newPath string, oldC, newC *certificate.Certificate, thresholdPct float64) certDiff {
	oldSummary := diffCertSummary{Target: oldC.Assessment.Target, Grade: oldC.DisplayGrade(), RiskScore: oldC.Assessment.RiskScore}
	newSummary := diffCertSummary{Target: newC.Assessment.Target, Grade: newC.DisplayGrade(), RiskScore: newC.Assessment.RiskScore}
	d := certDiff{
		OldFile: oldPath,
		NewFile: newPath,
		Old:     oldSummary,
		New:     newSummary,
		Assurance: assuranceDiff{
			OldGrade:     oldSummary.Grade,
			NewGrade:     newSummary.Grade,
			OldRiskScore: oldC.Assessment.RiskScore,
			NewRiskScore: newC.Assessment.RiskScore,
			RiskDelta:    newC.Assessment.RiskScore - oldC.Assessment.RiskScore,
		},
	}
	d.Assurance.Transition = fmt.Sprintf("Grade %s (%d) -> Grade %s (%d)", d.Assurance.OldGrade, d.Assurance.OldRiskScore, d.Assurance.NewGrade, d.Assurance.NewRiskScore)

	d.Findings = diffFindings(oldC.Assessment.Findings, newC.Assessment.Findings)
	d.Performance = diffPerformance(oldC, newC)
	d.Regression = evaluateRegression(d, thresholdPct)
	return d
}

func diffFindings(oldF, newF []certificate.Finding) findingsDiff {
	oldMap := map[string]certificate.Finding{}
	newMap := map[string]certificate.Finding{}
	for _, f := range oldF {
		oldMap[findingKey(f)] = f
	}
	for _, f := range newF {
		newMap[findingKey(f)] = f
	}
	out := findingsDiff{}
	for k, f := range newMap {
		ref := findingRef{ID: f.ID, Severity: f.Severity, Title: f.Title, Endpoint: f.URL}
		if _, ok := oldMap[k]; ok {
			out.Unchanged = append(out.Unchanged, ref)
		} else {
			out.New = append(out.New, ref)
			sev := strings.ToLower(strings.TrimSpace(f.Severity))
			if sev == "critical" || sev == "high" {
				out.NewCriticalHigh++
			}
		}
	}
	for k, f := range oldMap {
		if _, ok := newMap[k]; !ok {
			out.Fixed = append(out.Fixed, findingRef{ID: f.ID, Severity: f.Severity, Title: f.Title, Endpoint: f.URL})
		}
	}
	sort.Slice(out.New, func(i, j int) bool { return findingRefLess(out.New[i], out.New[j]) })
	sort.Slice(out.Fixed, func(i, j int) bool { return findingRefLess(out.Fixed[i], out.Fixed[j]) })
	sort.Slice(out.Unchanged, func(i, j int) bool { return findingRefLess(out.Unchanged[i], out.Unchanged[j]) })
	return out
}

func findingKey(f certificate.Finding) string {
	id := strings.TrimSpace(f.ID)
	if id == "" {
		id = strings.TrimSpace(f.Title)
	}
	return strings.ToLower(id) + "\n" + canonicalFindingEndpoint(f.URL)
}

func canonicalFindingEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	// Normalize obvious default ports.
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	q := u.Query().Encode() // normalizes query param ordering
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		// Local demo/test runs often use ephemeral ports; compare logical endpoint.
		if q != "" {
			return path + "?" + q
		}
		return path
	}
	hostPort := host
	if port != "" {
		hostPort = host + ":" + port
	}
	base := scheme + "://" + hostPort + path
	if q != "" {
		return base + "?" + q
	}
	return base
}

func findingRefLess(a, b findingRef) bool {
	if a.Severity != b.Severity {
		return a.Severity < b.Severity
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Endpoint != b.Endpoint {
		return a.Endpoint < b.Endpoint
	}
	return a.Title < b.Title
}

func diffPerformance(oldC, newC *certificate.Certificate) performanceDiff {
	oldHasPerf := hasPerf(oldC)
	newHasPerf := hasPerf(newC)
	oldRPS := perfFloat(oldC.Assessment.AvgRPS, oldHasPerf)
	newRPS := perfFloat(newC.Assessment.AvgRPS, newHasPerf)
	if oldRPS == nil && oldC.Assessment.Capacity != nil && oldC.Assessment.Capacity.Measured && oldC.Assessment.Capacity.MaxSafeRPS > 0 {
		v := oldC.Assessment.Capacity.MaxSafeRPS
		oldRPS = &v
	}
	if newRPS == nil && newC.Assessment.Capacity != nil && newC.Assessment.Capacity.Measured && newC.Assessment.Capacity.MaxSafeRPS > 0 {
		v := newC.Assessment.Capacity.MaxSafeRPS
		newRPS = &v
	}
	return performanceDiff{
		ThroughputRPS: makeRateDelta(oldRPS, newRPS, "rps"),
		LatencyP95MS:  makeMetricDelta(perfFloat(oldC.Assessment.P95MS, oldHasPerf), perfFloat(newC.Assessment.P95MS, newHasPerf)),
		LatencyP99MS:  makeMetricDelta(perfFloat(oldC.Assessment.P99MS, oldHasPerf), perfFloat(newC.Assessment.P99MS, newHasPerf)),
		ErrorRatePct:  makeRateDelta(perfFloat(oldC.Assessment.ErrorRatePct, oldHasPerf), perfFloat(newC.Assessment.ErrorRatePct, newHasPerf), "%"),
	}
}

func hasPerf(c *certificate.Certificate) bool {
	if c == nil {
		return false
	}
	a := c.Assessment
	return a.AvgRPS != 0 || a.P95MS != 0 || a.P99MS != 0 || a.ErrorRatePct != 0 || (a.Capacity != nil && a.Capacity.Measured)
}

func perfFloat(v float64, present bool) *float64 {
	if !present {
		return nil
	}
	vv := v
	return &vv
}

func makeMetricDelta(oldV, newV *float64) metricDelta {
	d := metricDelta{Old: oldV, New: newV, Available: oldV != nil || newV != nil}
	if oldV != nil && newV != nil {
		delta := *newV - *oldV
		d.Delta = &delta
		pct := 0.0
		if *oldV != 0 {
			pct = (delta / *oldV) * 100
		}
		d.DeltaPct = &pct
	}
	return d
}

func makeRateDelta(oldV, newV *float64, unit string) rateMetricDelta {
	d := rateMetricDelta{Old: oldV, New: newV, Unit: unit, Available: oldV != nil || newV != nil}
	if oldV != nil && newV != nil {
		delta := *newV - *oldV
		d.Delta = &delta
		pct := 0.0
		if *oldV != 0 {
			pct = (delta / *oldV) * 100
		}
		d.DeltaPct = &pct
	}
	return d
}

func evaluateRegression(d certDiff, thresholdPct float64) regressionSummary {
	r := regressionSummary{}
	if d.Findings.NewCriticalHigh > 0 {
		r.HasRegression = true
		r.Reasons = append(r.Reasons, fmt.Sprintf("%d new Critical/High finding(s)", d.Findings.NewCriticalHigh))
	}
	// Higher p99/error rate is bad.
	if d.Performance.LatencyP99MS.Available && d.Performance.LatencyP99MS.DeltaPct != nil && *d.Performance.LatencyP99MS.DeltaPct > thresholdPct {
		r.HasRegression = true
		r.Reasons = append(r.Reasons, fmt.Sprintf("p99 latency regressed by %.2f%%", *d.Performance.LatencyP99MS.DeltaPct))
	}
	if d.Performance.ErrorRatePct.Available && d.Performance.ErrorRatePct.DeltaPct != nil && *d.Performance.ErrorRatePct.DeltaPct > thresholdPct {
		r.HasRegression = true
		r.Reasons = append(r.Reasons, fmt.Sprintf("error rate regressed by %.2f%%", *d.Performance.ErrorRatePct.DeltaPct))
	}
	// Risk score increase is also a regression signal.
	if d.Assurance.RiskDelta > 0 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("risk score increased by +%d", d.Assurance.RiskDelta))
	}
	return r
}

func renderCertDiffTable(w io.Writer, d certDiff) {
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Sift cert diff")
	_, _ = fmt.Fprintln(w, "  Old:", d.OldFile)
	_, _ = fmt.Fprintln(w, "  New:", d.NewFile)
	_, _ = fmt.Fprintln(w)

	_, _ = fmt.Fprintln(w, "ASSURANCE & RISK")
	_, _ = fmt.Fprintf(w, "  %s\n", d.Assurance.Transition)
	_, _ = fmt.Fprintf(w, "  Risk delta: %+d\n", d.Assurance.RiskDelta)
	_, _ = fmt.Fprintln(w)

	_, _ = fmt.Fprintln(w, "SECURITY FINDINGS")
	_, _ = fmt.Fprintf(w, "  New: %d (Critical/High: %d)  Fixed: %d  Unchanged: %d\n", len(d.Findings.New), d.Findings.NewCriticalHigh, len(d.Findings.Fixed), len(d.Findings.Unchanged))
	printFindingRefs(w, "  New findings:", d.Findings.New)
	printFindingRefs(w, "  Fixed findings:", d.Findings.Fixed)
	_, _ = fmt.Fprintln(w)

	_, _ = fmt.Fprintln(w, "PERFORMANCE & SLA")
	printRateMetric(w, "  Throughput (RPS)", d.Performance.ThroughputRPS, true)
	printLatencyMetric(w, "  Latency p95 (ms)", d.Performance.LatencyP95MS)
	printLatencyMetric(w, "  Latency p99 (ms)", d.Performance.LatencyP99MS)
	printRateMetric(w, "  Error rate (%)", d.Performance.ErrorRatePct, false)
	_, _ = fmt.Fprintln(w)

	if d.Regression.HasRegression {
		_, _ = fmt.Fprintln(w, "REGRESSION: YES")
		for _, reason := range d.Regression.Reasons {
			_, _ = fmt.Fprintf(w, "  - %s\n", reason)
		}
	} else {
		_, _ = fmt.Fprintln(w, "REGRESSION: NO")
	}
}

func printFindingRefs(w io.Writer, title string, refs []findingRef) {
	if len(refs) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, title)
	for _, f := range refs {
		endpoint := f.Endpoint
		if endpoint == "" {
			endpoint = "-"
		}
		_, _ = fmt.Fprintf(w, "    - [%s] %s %s (%s)\n", strings.ToUpper(strings.TrimSpace(f.Severity)), f.ID, f.Title, endpoint)
	}
}

func printRateMetric(w io.Writer, label string, m rateMetricDelta, higherIsBetter bool) {
	if !m.Available {
		_, _ = fmt.Fprintf(w, "%s: N/A\n", label)
		return
	}
	_, _ = fmt.Fprintf(w, "%s: %s -> %s (%s, %s)\n", label, fmtFloat(m.Old), fmtFloat(m.New), fmtSigned(m.Delta), fmtSignedPct(m.DeltaPct))
}

func printLatencyMetric(w io.Writer, label string, m metricDelta) {
	if !m.Available {
		_, _ = fmt.Fprintf(w, "%s: N/A\n", label)
		return
	}
	_, _ = fmt.Fprintf(w, "%s: %s -> %s (%s, %s)\n", label, fmtFloat(m.Old), fmtFloat(m.New), fmtSigned(m.Delta), fmtSignedPct(m.DeltaPct))
}

func fmtFloat(v *float64) string {
	if v == nil {
		return "N/A"
	}
	return fmt.Sprintf("%.2f", *v)
}
func fmtSigned(v *float64) string {
	if v == nil {
		return "N/A"
	}
	return fmt.Sprintf("%+.2f", *v)
}
func fmtSignedPct(v *float64) string {
	if v == nil {
		return "N/A"
	}
	return fmt.Sprintf("%+.2f%%", *v)
}
