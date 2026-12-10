package audit360

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/pentest"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// ScoringVersion identifies the scoring/capacity-assessment rules used.
// Additive and deterministic; older reports may omit this field.
const ScoringVersion = "sift.audit360-scoring/v3"

func normalizeSeverity(s string) string {
	return shared.NormalizeSeverity(s)
}

func severityPenalty(sev string) int {
	switch normalizeSeverity(sev) {
	case "critical":
		return 30
	case "high":
		return 18
	case "medium":
		return 10
	case "low":
		return 4
	default:
		return 1
	}
}

func dedupeFindings(in []Finding) []Finding {
	index := make(map[string]int, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		f.Severity = normalizeSeverity(f.Severity)
		if strings.TrimSpace(f.ImpactSummary) == "" {
			f.ImpactSummary = defaultImpact(f.Severity)
		}
		if strings.TrimSpace(f.Remediation) == "" {
			f.Remediation = "Review this issue and apply the recommended fix before production use."
		}
		if strings.TrimSpace(f.Evidence) == "" {
			f.Evidence = defaultEvidence(f)
		}
		if strings.TrimSpace(f.Title) == "" {
			continue
		}
		// Group by weakness family when one is known: the core scan reports a
		// missing header per detail, per missing-header list and again from the
		// derived vulnerability list, so exact titles alone kept three rows for
		// one issue. Unknown families keep the exact composite key.
		key := strings.ToLower(strings.TrimSpace(f.Title)) + "|" + f.Severity + "|" + strings.ToLower(strings.TrimSpace(f.Remediation)) + "|" + strings.ToLower(strings.TrimSpace(f.Source))
		if fam := pentest.Family(f.Title, "", f.ImpactSummary); fam != "" {
			key = "family|" + fam
		}
		if at, seen := index[key]; seen {
			kept := out[at]
			if findingScore(f) > findingScore(kept) {
				f.Evidence = mergeFindingAlias(f.Evidence, kept.Title)
				out[at] = f
			} else {
				kept.Evidence = mergeFindingAlias(kept.Evidence, f.Title)
				out[at] = kept
			}
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if severityPenalty(out[i].Severity) != severityPenalty(out[j].Severity) {
			return severityPenalty(out[i].Severity) > severityPenalty(out[j].Severity)
		}
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

// findingSeverityRank orders severities for keeping the more serious duplicate.
var findingSeverityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

// findingScore ranks two findings that describe the same problem.
func findingScore(f Finding) int {
	score := findingSeverityRank[strings.ToLower(strings.TrimSpace(f.Severity))] * 10
	if strings.TrimSpace(f.RemediationURL) != "" {
		score++
	}
	return score
}

// mergeFindingAlias records a dropped duplicate's title once.
func mergeFindingAlias(evidence, title string) string {
	title = strings.TrimSpace(title)
	if title == "" {
		return evidence
	}
	note := "also reported as: " + title
	if strings.Contains(evidence, note) {
		return evidence
	}
	if strings.TrimSpace(evidence) == "" {
		return note
	}
	return evidence + "; " + note
}

func defaultEvidence(f Finding) string {
	switch strings.ToLower(strings.TrimSpace(f.Source)) {
	case "security_scan":
		return "Observed during automated security scan checks (headers/TLS/OWASP/lightweight probes) for the target."
	case "load_test":
		return "Observed from measured load-test telemetry during the audit run."
	case "evidence_quality":
		return "Derived from audit execution coverage and evidence availability for this run."
	default:
		return "Reported by audit analysis for this run; verify against raw evidence/artifacts when available."
	}
}

func defaultImpact(sev string) string {
	switch normalizeSeverity(sev) {
	case "critical":
		return "This can expose sensitive data or allow serious compromise if exploited."
	case "high":
		return "This significantly increases security or reliability risk for users and operations."
	case "medium":
		return "This weakens protection and can be abused in common attack scenarios."
	case "low":
		return "This is a smaller gap but can contribute to larger issues over time."
	default:
		return "Informational signal; review for context and hardening opportunities."
	}
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func finiteOrZero(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func nonNegFinite(v float64) float64 {
	v = finiteOrZero(v)
	if v < 0 {
		return 0
	}
	return v
}

func riskForOverall(score int) string {
	switch {
	case score >= 80:
		return RiskLow
	case score >= 55:
		return RiskModerate
	default:
		return RiskCritical
	}
}

// ComputeAssessment calculates component scores, overall score/risk, findings and notes.
// No values are fabricated: capacity metrics are only scored/labeled when measured.
// Scoring is evidence-based and transparent: deductions are driven by observed
// weaknesses, incomplete coverage, and unmeasured capacity/resilience evidence.
func ComputeAssessment(secFindings []Finding, securityPartial bool, load LoadOutcome) (ScoreBreakdown, string, []Finding, []string) {
	// Normalize measured load inputs so NaN/Infinity/negative values cannot
	// leak into scoring, notes, or cross-module assessment state.
	load.MaxSafeRPS = nonNegFinite(load.MaxSafeRPS)
	load.MaxObservedRPS = nonNegFinite(load.MaxObservedRPS)
	if load.MaxObservedUsers < 0 {
		load.MaxObservedUsers = 0
	}
	load.PeakErrorRatePct = nonNegFinite(load.PeakErrorRatePct)
	load.PeakP99MS = nonNegFinite(load.PeakP99MS)
	load.RejectSharePct = nonNegFinite(load.RejectSharePct)

	findings := []Finding{}
	notes := []string{}

	securityScore := 100
	capacityScore := 100
	resilienceScore := 100
	evidenceScore := 100
	coverageUnits := 2.0 // security evidence + capacity/load evidence
	coveredUnits := 0.0

	notes = append(notes, "Scoring model: evidence-based weighted assessment (security 35%, resilience 25%, capacity 25%, evidence quality 15%) with strict penalties for critical/high weaknesses and reduced confidence for untested/unmeasured areas.")

	// Security findings / coverage
	if securityPartial {
		coveredUnits += 0.5
		securityScore -= 15
		evidenceScore -= 20
		notes = append(notes, "Security scan completed partially; some checks may be unavailable or not tested.")
		findings = append(findings, Finding{
			Title:         "Security scan coverage incomplete",
			Severity:      "medium",
			ImpactSummary: "Some security checks could not be completed, so unknown risks may remain and the assessment confidence is reduced.",
			Remediation:   "Run the scan again with a reachable target and sufficient time/budget to complete all security checks.",
			Evidence:      "Security scan stage reported partial coverage or did not complete all checks within the audit budget.",
			Source:        "evidence_quality",
		})
	} else {
		coveredUnits += 1.0
		notes = append(notes, "Security scan stage completed and produced observed evidence (subject to the checks executed in this run).")
	}

	secWeaknesses := 0
	for _, f := range secFindings {
		sf := f
		sf.Severity = normalizeSeverity(sf.Severity)
		if strings.TrimSpace(sf.Source) == "" {
			sf.Source = "security_scan"
		}
		if strings.TrimSpace(sf.Evidence) == "" {
			sf.Evidence = defaultEvidence(sf)
		}
		findings = append(findings, sf)

		src := strings.ToLower(strings.TrimSpace(sf.Source))
		isLoadDerived := src == "load_test"
		if !isLoadDerived {
			secWeaknesses++
			switch sf.Severity {
			case "critical":
				securityScore -= 35
				evidenceScore -= 6
			case "high":
				securityScore -= 22
				evidenceScore -= 4
			case "medium":
				securityScore -= 12
				evidenceScore -= 3
			case "low":
				securityScore -= 6
				evidenceScore -= 2
			default:
				securityScore -= 2
				evidenceScore -= 1
			}
		}
	}
	if secWeaknesses > 0 {
		notes = append(notes, fmt.Sprintf("Security weaknesses/findings identified from observed evidence: %d (each fully listed in findings).", secWeaknesses))
	} else if !securityPartial {
		notes = append(notes, "No security weaknesses were reported by the executed security checks (absence of evidence in untested areas is not a guarantee).")
	}

	// Capacity/resilience/evidence components from load outcome.
	switch {
	case load.RejectedByTarget:
		// Access gate refused load: capacity/breaking point is unmeasurable (not a measured capacity failure).
		coveredUnits += 0.35
		capacityScore -= 25
		resilienceScore -= 10
		evidenceScore -= 20
		label := rejectionLabel(load.RejectStatusCode)
		findings = append(findings, Finding{
			Title:         fmt.Sprintf("Target refused load before capacity could be measured (HTTP %d)", load.RejectStatusCode),
			Severity:      "medium",
			ImpactSummary: fmt.Sprintf("The target answered %s to %.0f%% of requests during the ramp, so the probe measured the access gate rather than service capacity.", label, load.RejectSharePct),
			Remediation:   "Run the audit from an authorized client/network that the target accepts (or against a staging environment) to measure real capacity and breaking-point behavior.",
			Evidence:      fmt.Sprintf("Dominant response during ramp: %s on %.0f%% of observed requests. No breach/throughput/capacity figure is reported because the service itself was not exercised.", label, load.RejectSharePct),
			Source:        "evidence_quality",
		})
		notes = append(notes, fmt.Sprintf("Capacity not measurable: target answered %s to %.0f%% of requests during the ramp (access gate, not service capacity).", label, load.RejectSharePct))
		notes = append(notes, "Observed throughput/capacity figures suppressed because the target refused load traffic (access gate, not service capacity).")
		notes = append(notes, "Capacity and resilience-under-load were not measured due to target refusal; capacity score reflects no adverse measured capacity evidence in this run.")
	case load.ClientLimited:
		coveredUnits += 0.35
		capacityScore -= 20
		resilienceScore -= 10
		evidenceScore -= 20
		findings = append(findings, Finding{
			Title:         "Capacity not reliably measurable (client/network limited)",
			Severity:      "medium",
			ImpactSummary: "Most load-test errors were client/network transport failures, so the audit cannot confidently attribute breach behavior to the target service.",
			Remediation:   "Re-run the load test from a stable, sufficiently provisioned network/runner closer to the target, or use a distributed/approved load environment. Treat this as inconclusive capacity evidence.",
			Evidence:      fmt.Sprintf("Client/network transport errors dominated observed failures (%.0f%% of errors). No target-attributed breach/capacity figure is reported.", load.ClientLimitSharePct),
			Source:        "evidence_quality",
		})
		notes = append(notes, fmt.Sprintf("Capacity not reliably measurable: client/network transport errors dominated (%.0f%% of errors); target-attributed breach/capacity suppressed.", load.ClientLimitSharePct))
		notes = append(notes, "Re-run from a stable runner/network for attributable capacity evidence.")
	case load.Skipped:
		// Intentionally not executed (e.g. passive mode): no capacity measurement, not a failure.
		coveredUnits += 0.15
		evidenceScore -= 20
		capacityScore -= 10
		resilienceScore -= 10
		notes = append(notes, "Capacity/load testing skipped in passive mode (non-intrusive checks only); capacity metrics not measured.")
		notes = append(notes, "Sustainable capacity and breaking point were not measured in Passive mode; capacity score reflects limited/no load evidence.")
	case !load.Available:
		coveredUnits += 0.1
		capacityScore -= 35
		resilienceScore -= 20
		evidenceScore -= 25
		notes = append(notes, "Load evidence unavailable: capacity could not be measured in this run.")
		findings = append(findings, Finding{
			Title:         "Capacity test unavailable",
			Severity:      "high",
			ImpactSummary: "Without a measured load test, the system's real breaking point and resilience under load are unknown.",
			Remediation:   "Run the load test against an authorized, reachable target to measure safe capacity and failure thresholds.",
			Evidence:      "Load test stage did not produce measurable telemetry (unreachable target, execution error, or no samples).",
			Source:        "evidence_quality",
		})
	default:
		// Measured load evidence available.
		coveredUnits += 1.0
		if load.Breached {
			capacityScore -= 35
			resilienceScore -= 30
			impact := "The service reached a failure threshold during ramp-up, which means users may see errors or severe slowdowns under load."
			rem := "Increase capacity, optimize slow endpoints, add caching/queueing, and tune timeouts/autoscaling before higher traffic. Re-test to confirm improved safe capacity."
			if load.BreakingPointUsers > 0 {
				impact = fmt.Sprintf("The service hit failure thresholds around %d concurrent users, so higher traffic can cause errors or severe slowdowns.", load.BreakingPointUsers)
			}
			findings = append(findings, Finding{
				Title:         "Capacity limit reached during load test",
				Severity:      "high",
				ImpactSummary: impact,
				Remediation:   rem,
				Evidence: fmt.Sprintf(
					"Measured ramp result: breached=%v, breaking_point_users=%d, peak_observed_rps=%.2f, safe_rps_estimate=%.2f, peak_error_rate=%.2f%%, peak_p99_ms=%.0f, reason=%q.",
					load.Breached, load.BreakingPointUsers, load.MaxObservedRPS, load.MaxSafeRPS, load.PeakErrorRatePct, load.PeakP99MS, load.BreachReason),
				Source: "load_test",
			})
			notes = append(notes, fmt.Sprintf("Breaking point detected from measured telemetry: %s", load.BreachReason))
		} else {
			notes = append(notes, "No failure threshold breached within the audit's time/load window (not a guarantee under higher load).")
			if load.MaxObservedUsers >= 200 {
				resilienceScore += 2
			}
		}

		// Penalize poor observed reliability/latency (resilience) even without formal breach.
		if load.PeakErrorRatePct > 1.0 {
			pen := int(math.Min(15, math.Round(load.PeakErrorRatePct)))
			resilienceScore -= pen
			capacityScore -= pen / 2
		}
		if load.PeakP99MS > 1000 {
			pen := int(math.Min(12, math.Round((load.PeakP99MS-1000)/250)))
			resilienceScore -= pen
			capacityScore -= pen / 2
		}

		notes = append(notes, fmt.Sprintf(
			"Measured capacity evidence: observed peak throughput=%.2f RPS, observed peak users=%d, sustainable/safe capacity estimate=%.2f RPS (from samples meeting thresholds), peak error=%.2f%%, peak p99=%.0fms.",
			load.MaxObservedRPS, load.MaxObservedUsers, load.MaxSafeRPS, load.PeakErrorRatePct, load.PeakP99MS))
		if load.MaxSafeRPS > 0 && load.MaxObservedRPS > load.MaxSafeRPS {
			notes = append(notes, "Observed peak throughput can exceed sustainable/safe capacity estimate; sustainable/safe estimate is derived only from measured samples meeting error/latency thresholds.")
		}
	}

	coveragePct := int(math.Round(100.0 * coveredUnits / coverageUnits))
	if coveragePct < 0 {
		coveragePct = 0
	}
	if coveragePct > 100 {
		coveragePct = 100
	}
	// Evidence quality cannot exceed coverage-based confidence in a strong model.
	if evidenceScore > 30+coveragePct*7/10 {
		evidenceScore = 30 + coveragePct*7/10
	}
	notes = append(notes, fmt.Sprintf("Assessment coverage (evidence basis): %d%% of intended security+capacity/load scope produced measurable or observed evidence.", coveragePct))

	securityScore = clampScore(securityScore)
	capacityScore = clampScore(capacityScore)
	resilienceScore = clampScore(resilienceScore)
	evidenceScore = clampScore(evidenceScore)
	overall := clampScore(int(math.Round(0.35*float64(securityScore) + 0.25*float64(resilienceScore) + 0.25*float64(capacityScore) + 0.15*float64(evidenceScore))))

	findings = dedupeFindings(findings)

	// Enforce logical consistency: overall/risk must not contradict the most
	// severe measured/reported finding. A single critical or high finding cannot
	// coexist with a "low risk" or overly optimistic overall score.
	hasCritical, hasHigh := false, false
	for _, f := range findings {
		switch normalizeSeverity(f.Severity) {
		case "critical":
			hasCritical = true
		case "high":
			hasHigh = true
		}
	}
	risk := riskForOverall(overall)
	switch {
	case hasCritical:
		if overall > 54 {
			overall = 54
		}
		risk = RiskCritical
	case hasHigh:
		if overall > 79 {
			overall = 79
		}
		if risk == RiskLow {
			risk = RiskModerate
		}
	}
	overall = clampScore(overall)

	breakdown := ScoreBreakdown{
		Overall:         overall,
		Security:        securityScore,
		Resilience:      resilienceScore,
		Capacity:        capacityScore,
		EvidenceQuality: evidenceScore,
		Coverage:        coveragePct,
	}
	return breakdown, risk, findings, notes
}

// ComputeResilience calculates score/risk from scan and load outcomes.
// Backward-compatible wrapper around ComputeAssessment.
// No values are fabricated: capacity metrics are only scored when measured.
func ComputeResilience(secFindings []Finding, securityPartial bool, load LoadOutcome) (score int, risk string, findings []Finding, notes []string) {
	breakdown, risk, findings, notes := ComputeAssessment(secFindings, securityPartial, load)
	return breakdown.Overall, risk, findings, notes
}

// LoadOutcome captures measured load-test results (no fabricated values).
type LoadOutcome struct {
	Available          bool
	Breached           bool
	BreakingPointUsers int
	MaxSafeRPS         float64 // measured sustainable/safe RPS estimate from samples meeting thresholds
	MaxObservedRPS     float64 // measured observed peak throughput
	MaxObservedUsers   int
	PeakErrorRatePct   float64
	PeakP99MS          float64
	BreachReason       string
	// RejectedByTarget is set when the target refused the traffic itself
	// (dominant 401/403/407/429), making capacity unmeasurable in this run.
	RejectedByTarget bool
	RejectStatusCode int
	RejectSharePct   float64
	// ClientLimited is set when measurement was dominated by client/network
	// transport errors (timeouts/connection errors) rather than target HTTP
	// responses, so capacity/breach cannot be attributed to the target.
	ClientLimited       bool
	ClientLimitSharePct float64
	// Skipped indicates the load stage was intentionally not executed
	// (e.g. passive mode). No capacity penalty or fabricated measurement applies.
	Skipped bool
	Notes   []string
}

// RawEvidenceInput captures measured inputs for deterministic evidence hashing.
// Only observed/measured or explicitly provided configuration fields are included.
type RawEvidenceInput struct {
	TargetURL               string      `json:"target_url"`
	Mode                    string      `json:"mode,omitempty"`
	RequestedMaxDurationSec int         `json:"requested_max_duration_sec,omitempty"`
	SecurityPartial         bool        `json:"security_scan_partial"`
	SecurityFindings        []Finding   `json:"security_findings,omitempty"`
	Load                    LoadOutcome `json:"load"`
}

// ComputeRawEvidenceHash returns a deterministic SHA-256 hash of measured/raw
// evidence inputs and executed test configuration context. No synthetic metrics
// are added; fields are included as observed/provided.
func ComputeRawEvidenceHash(in RawEvidenceInput) (hash string, format string, err error) {
	// Normalize for determinism.
	normFindings := append([]Finding(nil), in.SecurityFindings...)
	sort.SliceStable(normFindings, func(i, j int) bool {
		if normFindings[i].Source != normFindings[j].Source {
			return normFindings[i].Source < normFindings[j].Source
		}
		if normFindings[i].Severity != normFindings[j].Severity {
			return normFindings[i].Severity < normFindings[j].Severity
		}
		if normFindings[i].Title != normFindings[j].Title {
			return normFindings[i].Title < normFindings[j].Title
		}
		return normFindings[i].Evidence < normFindings[j].Evidence
	})
	in.SecurityFindings = normFindings
	b, err := json.Marshal(in)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), "sha256(json:sift.audit360.raw-evidence/v1)", nil
}

// IsDemoStoreTarget reports whether targetURL matches the configured demo-store URL.
func IsDemoStoreTarget(targetURL, demoStoreURL string) bool {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" {
		return false
	}
	d, err := url.Parse(strings.TrimSpace(demoStoreURL))
	if err != nil || d.Host == "" {
		return false
	}
	uh := strings.ToLower(u.Hostname())
	dh := strings.ToLower(d.Hostname())
	up := effectivePort(u)
	dp := effectivePort(d)
	if up != dp {
		return false
	}
	if sameHost(uh, dh) {
		return true
	}
	// Accept localhost/127.0.0.1/::1 equivalence for demo store host.
	if isLoopbackHost(uh) && isLoopbackHost(dh) {
		return true
	}
	return false
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func sameHost(a, b string) bool { return strings.Trim(a, "[]") == strings.Trim(b, "[]") }

func isLoopbackHost(h string) bool {
	return shared.IsLoopbackHost(h)
}

// ParseTargetHostPort extracts host and port for scanners that need them.
func ParseTargetHostPort(targetURL string) (host string, port int, scheme string, err error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return "", 0, "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", 0, "", fmt.Errorf("target must use http:// or https://")
	}
	if u.Host == "" {
		return "", 0, "", fmt.Errorf("target has no host")
	}
	if u.User != nil {
		return "", 0, "", fmt.Errorf("target must not embed credentials")
	}
	scheme = strings.ToLower(u.Scheme)
	host = u.Hostname()
	p := u.Port()
	if p == "" {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		_, err = fmt.Sscanf(p, "%d", &port)
		if err != nil || port <= 0 || port > 65535 {
			return "", 0, "", fmt.Errorf("invalid target port")
		}
	}
	return host, port, scheme, nil
}
