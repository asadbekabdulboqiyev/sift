package scancmd

import (
	"fmt"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// scan_owasp.go - the OWASP Top 10 phase: run, evidence downgrades and
// printing. The --output-json document is defined here.

// ── output model ────────────────────────────────────────────────────────────

// scanExport is the --output-json document: the existing scan result plus the
// gated scan phases (OWASP statuses are strings, including "NOT TESTED").
type scanExport struct {
	*scanner.ScanResult
	OWASP              *owaspExport            `json:"owasp,omitempty"`
	Passive            []scanner.Vulnerability `json:"passive,omitempty"`
	Intrusive          []scanner.Vulnerability `json:"intrusive,omitempty"`
	OperatorAuthorized bool                    `json:"operator_authorized"`
}

// owaspCategoryResult is one merged OWASP category, ready for output/export.
type owaspCategoryResult struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Status        string   `json:"status"`
	Score         int      `json:"score"`
	ProbesCovered int      `json:"probes_covered"`
	Findings      []string `json:"findings"`
	Remediation   []string `json:"remediation"`
}

// owaspExport is the OWASP phase's contribution to the report.
type owaspExport struct {
	Paths      []string                        `json:"paths"`
	Categories map[string]*owaspCategoryResult `json:"categories"`
	Guard      scanner.GuardStats              `json:"guard"`
}

// owaspCategoryOrder is the canonical A01..A10 display order.
var owaspCategoryOrder = []string{"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"}

// intrusiveOWASPCategories are the categories whose probes are intrusive: with
// the gate's intrusive opt-in off the checker never runs them, so they come
// back with no evidence at all.
var intrusiveOWASPCategories = []string{"A03", "A05", "A07", "A10"}

// fabricatedIntrusiveCategories are the intrusive categories whose checker
// bodies emit findings even when the safety gate refused every probe they
// sent. A07, for example, reports "no brute force protection" simply because
// its twenty blocked login attempts never produced a lockout — not because any
// attempt was actually made. None of these categories has a probe that runs
// outside the gate, so with zero gate coverage their findings cannot be
// evidence and are dropped in favour of NOT TESTED.
//
// A05 is deliberately NOT in this list: it also dials common service ports
// directly, outside the gate, so a finding it reports with zero gate coverage
// can be a real exposure and must stand.
var fabricatedIntrusiveCategories = []string{"A03", "A07", "A10"}

// ── OWASP phase ─────────────────────────────────────────────────────────────

// runOWASPScan runs the OWASP checker against every base URL and merges the
// categories, applying the coverage-honesty mapping and the TLS/header
// evidence downgrades. It prints nothing; the caller renders.
func runOWASPScan(bases []string, g *scanner.Guard, tlsInfo *scanner.TLSInfo, secInfo *scanner.SecurityInfo, httpInfo *scanner.HTTPInfo) *owaspExport {
	out := &owaspExport{
		Paths:      append([]string(nil), bases...),
		Categories: make(map[string]*owaspCategoryResult, len(owaspCategoryOrder)),
	}

	type acc struct {
		name        string
		score       int
		covered     int
		coverStatus string // worst status seen on a path where this category had coverage
		anyStatus   string // worst status seen on any path
		findings    []string
		remediation []string
	}
	accs := make(map[string]*acc, len(owaspCategoryOrder))
	seenFindings := make(map[string]bool)

	for _, base := range bases {
		checker := scanner.NewOWASPChecker(base)
		checker.Requester = g
		checker.DialControl = g.DialControl()
		report := checker.CheckAll()
		coverage := checker.ProbeCoverage()

		for _, id := range owaspCategoryOrder {
			cat := report.Categories[id]
			if cat == nil {
				continue
			}
			a := accs[id]
			if a == nil {
				a = &acc{name: cat.Name, score: cat.Score}
				accs[id] = a
			}
			if cat.Score < a.score {
				a.score = cat.Score
			}
			a.anyStatus = worseStatus(a.anyStatus, cat.Status)
			if coverage[id] > 0 {
				a.covered += coverage[id]
				a.coverStatus = worseStatus(a.coverStatus, cat.Status)
			}
			// Union the findings, keeping the remediation list aligned.
			for i, f := range cat.Findings {
				if seenFindings[f] {
					continue
				}
				seenFindings[f] = true
				a.findings = append(a.findings, f)
				rem := ""
				if i < len(cat.Remediation) {
					rem = cat.Remediation[i]
				}
				a.remediation = append(a.remediation, rem)
			}
		}
	}

	for _, id := range owaspCategoryOrder {
		a := accs[id]
		if a == nil {
			continue
		}
		// Only a path that actually reached the server may set the computed
		// status; a path with no coverage has no status to contribute.
		computed := a.coverStatus
		if computed == "" {
			computed = a.anyStatus
		}
		findings := a.findings
		if findings == nil {
			findings = []string{}
		}
		remediation := a.remediation
		if remediation == nil {
			remediation = []string{}
		}
		catRes := &owaspCategoryResult{
			ID:            id,
			Name:          a.name,
			Status:        mapOWASPStatus(computed, a.covered, len(a.findings)),
			Score:         a.score,
			ProbesCovered: a.covered,
			Findings:      findings,
			Remediation:   remediation,
		}
		if fabricatesFindings(catRes.ID, catRes.ProbesCovered, catRes.Findings) {
			catRes.ProbesCovered = 0
			catRes.Findings = make([]string, 0)
			catRes.Remediation = make([]string, 0)
			catRes.Score = 100
			catRes.Status = statusNotTested
		}
		out.Categories[id] = catRes
	}

	applyOWASPEvidenceDowngrades(out, tlsInfo, secInfo, httpInfo)
	if g != nil {
		out.Guard = g.Stats()
	}
	return out
}

// mapOWASPStatus is the coverage-honesty rule, in its entirety:
//
//	covered  + clean    → PASS
//	covered  + warning  → WARNING   (the checker's own status is trusted)
//	covered  + fail     → FAIL
//	uncovered + clean   → NOT TESTED
//	uncovered + findings→ FAIL      (evidence beats coverage)
//
// It never returns PASS for an uncovered category: an untested category must
// not look like a clean one. When findings exist but no probe reached the
// server, the category is not clean, and with nothing to soften it the honest
// answer is FAIL — never a pass on no coverage.
func mapOWASPStatus(computed string, covered, findings int) string {
	if covered > 0 {
		return computed
	}
	if findings > 0 {
		return "FAIL"
	}
	return statusNotTested
}

// statusRank orders the statuses by severity for the worst-wins merges.
// The rule lives in internal/shared with the dashboard's equivalent ranking.
func statusRank(s string) int {
	return shared.OWASPStatusRank(s)
}

// worseStatus returns the more severe of two statuses.
func worseStatus(a, b string) string {
	return shared.OWASPWorstStatus(a, b)
}

// escalateStatus makes current at least as severe as target. It never returns
// PASS (targets are never PASS), and a NOT TESTED status yields to conclusive
// evidence, because "no evidence" is not a clean result to defend.
func escalateStatus(current, target string) string {
	if statusRank(target) == 0 {
		return current
	}
	if current == statusNotTested {
		return target
	}
	if statusRank(target) > statusRank(current) {
		return target
	}
	return current
}

// fabricatesFindings reports whether a category that produced findings with
// zero gate coverage is known to emit them structurally rather than from
// evidence. Such findings are an artefact of the checker's shape, not a
// signal, and must be discarded before reporting.
func fabricatesFindings(id string, covered int, findings []string) bool {
	if len(findings) == 0 || covered > 0 {
		return false
	}
	for _, c := range fabricatedIntrusiveCategories {
		if c == id {
			return true
		}
	}
	return false
}

// applyOWASPEvidenceDowngrades folds the TLS and security-header evidence this
// command already collects into A02/A05, which the OWASP probes themselves can
// only partially see. It only ever makes a status MORE severe.
func applyOWASPEvidenceDowngrades(out *owaspExport, tlsInfo *scanner.TLSInfo, secInfo *scanner.SecurityInfo, httpInfo *scanner.HTTPInfo) {
	if out == nil {
		return
	}
	// A02 Cryptographic Failures: a deprecated protocol version or an expired
	// certificate is conclusive evidence from the TLS phase, which does not go
	// through the OWASP probes at all.
	if cat := out.Categories["A02"]; cat != nil && tlsSignatureBad(tlsInfo) {
		cat.Status = escalateStatus(cat.Status, "FAIL")
	}
	// A05 Security Misconfiguration: security headers that are provably absent
	// are conclusive evidence collected by the security-headers phase.
	if cat := out.Categories["A05"]; cat != nil {
		if missing := securityHeaderEvidence(secInfo, httpInfo); len(missing) > 0 {
			target := "WARNING"
			if len(missing) >= 3 {
				target = "FAIL"
			}
			cat.Status = escalateStatus(cat.Status, target)
		}
	}
}

// tlsSignatureBad reports whether the TLS phase found a deprecated protocol
// version or an expired certificate.
func tlsSignatureBad(t *scanner.TLSInfo) bool {
	if t == nil {
		return false
	}
	switch t.Version {
	case "TLS 1.0", "TLS 1.1":
		return true
	}
	return t.Certificate != nil && t.Certificate.IsExpired
}

// securityHeaderEvidence returns the security headers known to be missing,
// preferring the dedicated security-headers phase and falling back to the raw
// HTTP header map when that phase did not run.
func securityHeaderEvidence(sec *scanner.SecurityInfo, httpInfo *scanner.HTTPInfo) []string {
	if sec != nil {
		return sec.MissingHeaders
	}
	if httpInfo == nil {
		return nil
	}
	var missing []string
	for _, h := range []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
	} {
		found := false
		for k := range httpInfo.Headers {
			if strings.EqualFold(k, h) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, h)
		}
	}
	return missing
}

// notTestedIDs lists the categories reported as NOT TESTED, in order.
func notTestedIDs(out *owaspExport) []string {
	if out == nil {
		return nil
	}
	var ids []string
	for _, id := range owaspCategoryOrder {
		if c := out.Categories[id]; c != nil && c.Status == statusNotTested {
			ids = append(ids, id)
		}
	}
	return ids
}

// onlyIntrusive reports whether every id belongs to the intrusive family.
func onlyIntrusive(ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		found := false
		for _, i := range intrusiveOWASPCategories {
			if i == id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// notTestedReason explains, in one line, why categories produced no evidence.
func notTestedReason(ids []string, intrusiveAllowed, dryRun bool, st scanner.GuardStats) string {
	if onlyIntrusive(ids) && (!intrusiveAllowed || st.RefusedIntrusive > 0) {
		return "intrusive probes are off; enable with --intrusive"
	}
	if dryRun {
		return "dry-run is on: the policy was evaluated and nothing was sent"
	}
	switch {
	case st.RefusedOutOfScope > 0:
		return "the safety gate refused them as out of scope"
	case st.RefusedBudget > 0:
		return "the request budget was exhausted"
	case st.RefusedRate > 0:
		return "the per-host rate limit refused them"
	}
	return "no probe reached the server (gate refusal, dry-run, or connection failure)"
}

// printOWASP prints one line per category, with NOT TESTED as a distinct,
// clearly non-passing status.
func printOWASP(out *owaspExport, verbose bool) {
	if out == nil {
		return
	}
	fmt.Println()
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("  OWASP TOP 10 — COVERAGE-AWARE RESULTS")
	fmt.Println("═══════════════════════════════════════════════════════════════")
	for _, id := range owaspCategoryOrder {
		cat := out.Categories[id]
		if cat == nil {
			continue
		}
		fmt.Printf("  %s %s: %s\n", cat.ID, cat.Name, cat.Status)
		if verbose {
			fmt.Printf("      probes answered: %d, score: %d\n", cat.ProbesCovered, cat.Score)
			for i, f := range cat.Findings {
				fmt.Printf("      - %s\n", f)
				if i < len(cat.Remediation) && cat.Remediation[i] != "" {
					fmt.Printf("        fix: %s\n", cat.Remediation[i])
				}
			}
		}
	}
}

// printGuardStats prints the safety-gate accounting, including the refusal
// breakdown, so a quiet scan can be told apart from a refused one.
func printGuardStats(st scanner.GuardStats) {
	fmt.Printf("  guard: sent=%d refused=%d (out-of-scope=%d intrusive=%d budget=%d rate=%d dry-run=%d)",
		st.RequestsSent, st.RequestsRefused, st.RefusedOutOfScope, st.RefusedIntrusive,
		st.RefusedBudget, st.RefusedRate, st.RefusedDryRun)
	if st.DryRunChecked > 0 {
		fmt.Printf(" dry-run-checked=%d", st.DryRunChecked)
	}
	fmt.Printf(" bytes-read=%d\n", st.BytesRead)
}

// printProbeFindings prints the findings of a gated phase.
func printProbeFindings(vulns []scanner.Vulnerability, verbose bool) {
	if len(vulns) == 0 {
		fmt.Println("    no findings")
		return
	}
	icons := map[string]string{
		"critical": "🔴",
		"high":     "🟠",
		"medium":   "🟡",
		"low":      "🔵",
		"info":     "⚪",
	}
	for _, v := range vulns {
		icon := icons[v.Severity]
		if icon == "" {
			icon = "⚪"
		}
		fmt.Printf("    %s [%s] %s\n", icon, strings.ToUpper(v.Severity), v.Title)
		fmt.Printf("       id: %s category: %s\n", v.ID, v.Category)
		if v.URL != "" {
			fmt.Printf("       url: %s\n", shared.LogSafe(v.URL))
		}
		if v.Parameter != "" {
			fmt.Printf("       parameter: %s\n", shared.LogSafe(v.Parameter))
		}
		if verbose {
			if v.Evidence != "" {
				fmt.Printf("       evidence: %s\n", v.Evidence)
			}
			if v.Remediation != "" {
				fmt.Printf("       fix: %s\n", v.Remediation)
			}
		}
	}
}
