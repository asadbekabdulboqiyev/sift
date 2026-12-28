package dashboard

// owasp_assembly.go — honest result assembly for the OWASP scan view:
// tested-only scoring, NOT TESTED disclosure, confidence summary and
// attack-surface graph. Split out of owasp.go (same package, no
// behavior change); the handler keeps execution and writing.

import (
	"fmt"
	"strings"

	pentestgraph "github.com/asadbekabdulboqiyev/sift/internal/pentest"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

type owaspAssembly struct {
	target          string
	cats            []OWASPCategoryResult
	allFindings     []OWASPFinding
	tested          int
	passed          int
	notTested       []string
	notes           []string
	gateStats       scanner.GuardStats
	scope           []string
	req             OWASPScanRequest
	intrusive       bool
	scanInsecureTLS bool
}

func assembleOWASPResult(a owaspAssembly) OWASPScanResult {
	notes := a.notes
	// Score and grade cover the categories that were actually tested. Claiming
	// a grade over untested categories would be the exact dishonesty this tool
	// exists to avoid, so the counts travel with the score.
	score, grade := 0, ""
	if a.tested > 0 {
		score = (100*a.passed + a.tested/2) / a.tested
		grade = owaspGrade(score)
	}
	if len(a.notTested) > 0 {
		notes = append(notes, fmt.Sprintf(
			"NOT TESTED: %s — no probe reached the server for these categories (gate refusal, dry run, or connection failure). Score covers %d of %d categories.",
			strings.Join(a.notTested, ", "), a.tested, len(owaspCategoryIDs)))
	}

	// Confidence summary: regroup the confidence already carried by findings.
	// No new findings are created; empty/unknown values count as unchecked.
	confidences := make([]string, 0, len(a.allFindings))
	for _, f := range a.allFindings {
		confidences = append(confidences, f.Confidence)
	}
	notes = append(notes, dashboardConfidenceSummary(confidences))
	if warn := dashboardTLSVerifyWarning(a.scanInsecureTLS); warn != "" {
		notes = append(notes, warn)
	}

	st := a.gateStats
	if st.RequestsRefused > 0 {
		notes = append(notes, fmt.Sprintf(
			"Gate refused %d probe(s): out-of-scope=%d intrusive-off=%d budget=%d rate=%d dry-run=%d.",
			st.RequestsRefused, st.RefusedOutOfScope, st.RefusedIntrusive,
			st.RefusedBudget, st.RefusedRate, st.RefusedDryRun))
	}

	scopeOut := a.scope
	if a.req.AllowAll {
		scopeOut = []string{"* (allow-all)"}
	}

	var graphRows []pentestgraph.Finding
	for _, f := range a.allFindings {
		graphRows = append(graphRows, pentestgraph.Finding{
			ID: f.ID, Title: f.Title, Severity: f.Severity, CWE: f.CWE,
			URL: a.target, Evidence: f.Evidence,
			Request: f.Request, Response: f.Response,
		})
	}

	return OWASPScanResult{
		OK:            true,
		Target:        a.target,
		Scope:         scopeOut,
		DryRun:        a.req.DryRun,
		Intrusive:     a.intrusive,
		Passive:       a.req.Passive,
		Tested:        a.tested,
		Total:         len(owaspCategoryIDs),
		Score:         score,
		Grade:         grade,
		Categories:    a.cats,
		Findings:      a.allFindings,
		Gate:          st,
		Notes:         notes,
		AttackSurface: pentestgraph.BuildGraph(a.target, graphRows),
	}
}
