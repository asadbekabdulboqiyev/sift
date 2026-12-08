package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/app"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	pentestgraph "github.com/asadbekabdulboqiyev/sift/internal/pentest"
	proreport "github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// --- OWASP control plane ----------------------------------------------------
//
// The dashboard exposes the same OWASP Top 10 checker the CLI runs, through the
// same safety gate, so a browser user is never a back door around the tool's
// own rules:
//
//   - The scope defaults to the host in the target the operator typed. Nothing
//     else on the internet is contacted, not even by a redirect.
//   - Intrusive probes (payloads, logins, write methods) stay OFF until the
//     request explicitly asks for them, and asking for them makes the request
//     an offensive operation for the authorization gate.
//   - A category whose probes never reached the server is reported
//     "NOT TESTED", never PASS. Coverage, not confidence.
//   - Every gate decision is written to the same append-only audit log the CLI
//     uses, so the web path cannot quietly bypass the consent trail.

// owaspStatus applies the coverage-honesty rule.
//
// A category whose probes never reached the server (gate refused them, dry-run
// was on, or the connection failed) produced no evidence, so it is NOT TESTED
// rather than PASS. It can only hold or downgrade the checker's own verdict:
// there is no input here that turns anything into PASS.
func owaspStatus(checkerStatus string, coverage int) string {
	// The rule lives in internal/shared so the CLI's pentest report and this
	// browser endpoint cannot drift into two different verdicts.
	return shared.OWASPStatus(checkerStatus, coverage)
}

// owaspWorstStatus merges verdicts for the same category across several scanned
// paths: FAIL beats WARNING beats PASS. Scanning a second path may only make
// the picture worse, never better.
func owaspWorstStatus(a, b string) string {
	return shared.OWASPWorstStatus(a, b)
}

// owaspGrade maps a score to the same letter grade as the CLI and the rest of
// the dashboard. It is a thin wrapper, not a second ladder: the OWASP view used
// to award 69 a D while the pentest view awarded it a C.
func owaspGrade(score int) string {
	return proreport.GradeForScore(score)
}

// owaspSplitConfidence lifts the "confidence=<level>; <observation>" prefix
// scanner findings carry (there is no Confidence field on Vulnerability) back
// into its own column. Delegates to the shared definition.
func owaspSplitConfidence(evidence string) (confidence, rest string) {
	return shared.SplitEvidenceConfidence(evidence)
}

// owaspToFinding converts a scanner finding into the API shape.
func owaspToFinding(v scanner.Vulnerability) OWASPFinding {
	confidence, evidence := owaspSplitConfidence(v.Evidence)
	return OWASPFinding{
		ID:         v.ID,
		Severity:   v.Severity,
		Title:      v.Title,
		Parameter:  v.Parameter,
		CWE:        v.CWE,
		Confidence: confidence,
		Evidence:   evidence,
	}
}

// newBoundOWASPChecker is the single place a checker is wired to a Guard. Both
// the OWASP and the pentest handlers use it: the checker owns dial paths the
// Guard's HTTP client never sees (the deprecated-TLS probe), so binding only
// Requester would leave those sockets outside the authorization decision.
// The wiring itself lives in internal/app (shared with audit360).
func newBoundOWASPChecker(base string, gate *scanner.Guard) *scanner.OWASPChecker {
	return app.NewBoundOWASPChecker(base, gate)
}

// handleOWASPScan runs the OWASP Top 10 checker (plus the optional passive and
// intrusive families) against an operator-supplied target.
//
// Order matters: validate, then serialize (one scan at a time), then authorize,
// then build the gate, then send anything. The authorization decision is
// recorded whether it allows or denies.
func (s *Server) handleOWASPScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		owaspWriteError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		owaspWriteError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}

	// One scan at a time: a second click gets a clear 409 instead of a second
	// set of probes racing the first.
	select {
	case s.owaspSem <- struct{}{}:
	default:
		owaspWriteError(w, http.StatusConflict, "a scan is already running — wait for it to finish")
		return
	}
	defer func() { <-s.owaspSem }()

	r.Body = http.MaxBytesReader(w, r.Body, owaspMaxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req OWASPScanRequest
	if err := dec.Decode(&req); err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	parsed, err := owaspValidateTarget(req.Target)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := parsed.String()
	paths, err := owaspValidatePaths(req.Paths)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	rps, budget, timeout, err := owaspValidateFlags(&req)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	intrusive := req.Intrusive || len(req.Enable) > 0
	intrusiveOpts, err := owaspFamilyOptions(req.Intrusive, req.Enable)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Authorization: a passive scan is an OpScan; anything intrusive is an
	// OpPentest and needs a ticket.
	op := authz.OpScan
	if intrusive {
		op = authz.OpPentest
	}
	decision, err := owaspGate(op, target, req.Authorized)
	if err != nil {
		code, msg := gateHTTPError(err)
		owaspWriteError(w, code, msg)
		return
	}
	auditErr := owaspAudit(authz.Entry{
		Action:  op.String(),
		Targets: []string{target},
		Actor:   auditActor(r.Context()),
		IPs:     decision.IPs,
		Class:   decision.Class,
		Allowed: decision.Allowed,
		Rule:    decision.Rule,
		Reason:  decision.Reason + scopeAuditSuffix(req.Allow, req.AllowAll, false),
		Argv:    []string{"Sift dashboard", "POST /api/owasp/scan"},
	})
	if !decision.Allowed {
		// Deny is the safe action, so a broken audit trail must not turn a
		// refusal into a scan — but say so, because the trail is now incomplete.
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, owaspDeny{OK: false, Denied: true, Reason: reason})
		return
	}
	if auditErr != nil {
		// Fail closed: an allowed scan that cannot be recorded is not an
		// authorized scan.
		owaspWriteError(w, http.StatusInternalServerError,
			"cannot record the authorization decision: "+auditErr.Error())
		return
	}

	// Scope: the host the operator named, unless they widened or replaced it.
	scope := app.ScanScope(req.AllowAll, req.Allow, owaspScopeHost(parsed))

	gate, err := app.NewScanGuard(scope, req.AllowAll, intrusive, req.DryRun, rps, budget, timeout, decision.ClassValue)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, "invalid probe policy: "+err.Error())
		return
	}

	var notes []string
	if req.DryRun {
		notes = append(notes, "Dry run: the probe policy was evaluated and nothing was sent.")
	}
	if !intrusive {
		notes = append(notes,
			"Intrusive probes are off, so A03/A05/A07/A10 can only be tested by passive checks; enable intrusive probes to test them properly.")
	}

	// --- The checker itself -------------------------------------------------
	// Paths: the target as given, plus any extra root-relative paths.
	bases := []string{target}
	if len(paths) > 0 {
		bases = bases[:0]
		for _, p := range paths {
			u := *parsed
			u.Path = p
			u.RawQuery = ""
			bases = append(bases, u.String())
		}
	}

	statuses := make(map[string]string, len(owaspCategoryIDs))
	findings := make(map[string][]OWASPFinding, len(owaspCategoryIDs))
	remediation := make(map[string][]string, len(owaspCategoryIDs))
	names := make(map[string]string, len(owaspCategoryIDs))
	coverage := make(map[string]int, len(owaspCategoryIDs))

	var scanInsecureTLS bool
	for _, base := range bases {
		checker := newBoundOWASPChecker(base, gate)
		report := checker.CheckAll()
		if report.InsecureTLS || checker.InsecureTLS {
			scanInsecureTLS = true
		}
		for _, id := range owaspCategoryIDs {
			cat, ok := report.Categories[id]
			if !ok {
				continue
			}
			names[id] = cat.Name
			coverage[id] += checker.ProbeCoverage()[id]
			// Several paths are scanned: keep the worst verdict seen for the
			// category, never the best one.
			statuses[id] = owaspWorstStatus(statuses[id], cat.Status)
			for i, f := range cat.Findings {
				conf := ""
				ev := ""
				req := ""
				resp := ""
				if i < len(cat.FindingsConfidence) {
					conf = cat.FindingsConfidence[i]
				}
				if i < len(cat.FindingsEvidence) {
					ev = cat.FindingsEvidence[i]
				}
				if i < len(cat.FindingsRequest) {
					req = cat.FindingsRequest[i]
				}
				if i < len(cat.FindingsResponse) {
					resp = cat.FindingsResponse[i]
				}
				findings[id] = append(findings[id], OWASPFinding{
					Title:      f,
					Confidence: conf,
					Evidence:   ev,
					Request:    req,
					Response:   resp,
				})
			}
			remediation[id] = append(remediation[id], cat.Remediation...)
		}
	}

	// Passive and intrusive families: extra, finer-grained findings on top of
	// the ten categories. Both go through the same gate, via the shared
	// app service (no verifier annotation on this surface — same as before).
	var allFindings []OWASPFinding
	app.RunFamilies(context.Background(), target, gate, nil, app.FamilyOptions{
		Passive:       req.Passive,
		PassiveOpts:   scanner.PassiveOptions{Paths: paths, HTTP3: req.HTTP3},
		Intrusive:     intrusive,
		IntrusiveOpts: intrusiveOpts,
	}, app.FamilyCallbacks{
		OnFinding: func(f scanner.Vulnerability) {
			allFindings = append(allFindings, owaspToFinding(f))
		},
		OnPassiveError: func(err error) {
			notes = append(notes, "Passive checks skipped: "+err.Error())
		},
		OnIntrusiveFamilies: func(families []string) {
			notes = append(notes, "Intrusive families: "+strings.Join(families, ", ")+
				". These probes can change server state; the target must be yours.")
		},
		OnIntrusiveError: func(err error) {
			notes = append(notes, "Intrusive checks skipped: "+err.Error())
		},
	})

	// --- Honest assembly ----------------------------------------------------
	// Verdicts/counts come from the shared app helper (same rule as the
	// pentest War Room); this handler keeps its tested-only score below.
	cats := make([]OWASPCategoryResult, 0, len(owaspCategoryIDs))
	verdicts, tested, passed, notTested := app.CategoryVerdicts(owaspCategoryIDs, statuses, names, coverage)
	for _, v := range verdicts {
		id := v.ID
		fs := findings[id]
		seen := make(map[string]bool, len(fs))
		var titles []string
		var detail []OWASPFinding
		for _, f := range fs {
			if seen[f.Title] {
				continue
			}
			seen[f.Title] = true
			titles = append(titles, f.Title)
			detail = append(detail, f)
		}
		cats = append(cats, OWASPCategoryResult{
			ID:             id,
			Name:           v.Name,
			Status:         v.Status,
			Findings:       titles,
			Remediation:    dedupe(remediation[id]),
			FindingsDetail: detail,
		})
	}

	// Score and grade cover the categories that were actually tested. Claiming
	// a grade over untested categories would be the exact dishonesty this tool
	// exists to avoid, so the counts travel with the score.
	score, grade := 0, ""
	if tested > 0 {
		score = (100*passed + tested/2) / tested
		grade = owaspGrade(score)
	}
	if len(notTested) > 0 {
		notes = append(notes, fmt.Sprintf(
			"NOT TESTED: %s — no probe reached the server for these categories (gate refusal, dry run, or connection failure). Score covers %d of %d categories.",
			strings.Join(notTested, ", "), tested, len(owaspCategoryIDs)))
	}

	// Confidence summary: regroup the confidence already carried by findings.
	// No new findings are created; empty/unknown values count as unchecked.
	confidences := make([]string, 0, len(allFindings))
	for _, f := range allFindings {
		confidences = append(confidences, f.Confidence)
	}
	notes = append(notes, dashboardConfidenceSummary(confidences))
	if warn := dashboardTLSVerifyWarning(scanInsecureTLS); warn != "" {
		notes = append(notes, warn)
	}

	st := gate.Stats()
	if st.RequestsRefused > 0 {
		notes = append(notes, fmt.Sprintf(
			"Gate refused %d probe(s): out-of-scope=%d intrusive-off=%d budget=%d rate=%d dry-run=%d.",
			st.RequestsRefused, st.RefusedOutOfScope, st.RefusedIntrusive,
			st.RefusedBudget, st.RefusedRate, st.RefusedDryRun))
	}

	scopeOut := scope
	if req.AllowAll {
		scopeOut = []string{"* (allow-all)"}
	}

	w.Header().Set("Content-Type", "application/json")
	var graphRows []pentestgraph.Finding
	for _, f := range allFindings {
		graphRows = append(graphRows, pentestgraph.Finding{
			ID: f.ID, Title: f.Title, Severity: f.Severity, CWE: f.CWE,
			URL: target, Evidence: f.Evidence,
			Request: f.Request, Response: f.Response,
		})
	}

	writeJSON(w, OWASPScanResult{
		OK:            true,
		Target:        target,
		Scope:         scopeOut,
		DryRun:        req.DryRun,
		Intrusive:     intrusive,
		Passive:       req.Passive,
		Tested:        tested,
		Total:         len(owaspCategoryIDs),
		Score:         score,
		Grade:         grade,
		Categories:    cats,
		Findings:      allFindings,
		Gate:          st,
		Notes:         notes,
		AttackSurface: pentestgraph.BuildGraph(target, graphRows),
	})
}

// owaspWriteError writes a JSON error body, so the UI never has to parse a
// plain-text http.Error response.
func owaspWriteError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	writeJSON(w, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

// dedupe keeps repeated findings/remediation strings out of the report while
// preserving first-seen order.
func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
