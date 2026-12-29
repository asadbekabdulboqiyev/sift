package dashboard

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

const audit360MaxBody = 16 << 10

func (s *Server) ensureAudit360Manager() *audit360.Manager {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.audit360 == nil {
		// Seal with the persistent 360° identity, not a throwaway key: a report
		// a customer downloads must be attributable to this install, which is
		// what lets `sift audit360 verify --key <hex>` mean something.
		//
		// SIFT_SIGNER switches that identity to an enterprise backend (Vault
		// Transit, PKCS#11, ...). A broken reference never silently falls back
		// to the local key: the manager receives an always-failing signer, so
		// the report records why it is unsigned (fail closed, no downgrade).
		if ref := strings.TrimSpace(os.Getenv("SIFT_SIGNER")); ref != "" {
			if sgn, err := attest.ResolveSigner(context.Background(), ref); err != nil {
				// #nosec G706 -- ref is quoted with %q, so it cannot forge a log line.
				log.Printf("dashboard: SIFT_SIGNER %q is unusable: %v", ref, err)
				s.audit360 = audit360.NewManagerWithSigner(attest.ErrorSigner{Err: err})
			} else {
				s.audit360 = audit360.NewManagerWithSigner(sgn)
			}
		} else {
			s.audit360 = audit360.NewManagerWithSignerKey(audit360SigningKeyPath())
		}
		// Let the live War Room stream the real Merkle-anchor and witness
		// steps instead of a canned animation.
		s.audit360.SetSealAnchorer(s.anchorAudit360)
		// Keep the run history across restarts: a sealed report is evidence,
		// not a cache entry.
		if err := s.audit360.SetStoreDir(filepath.Join(authz.ConfigHome(), "audit360", "jobs")); err != nil {
			log.Printf("dashboard: audit360 history: %v", err)
		}
	}
	return s.audit360
}

// audit360SigningKeyPath is the same home the certificate key lives in, so one
// backup covers every identity the install issues with.
func audit360SigningKeyPath() string {
	return filepath.Join(authz.ConfigHome(), "audit360-key.pem")
}

func (s *Server) demoStoreTargetURL() string {
	s.mu.RLock()
	st := s.store
	s.mu.RUnlock()
	if st == nil {
		return "http://127.0.0.1:8090"
	}
	return st.URL()
}

// audit360Gate runs the authorization decision the CLI runs before it touches a
// target. The 360° audit is an OpScan: it is not an exploit run, but it does
// send traffic, so the class-based boundary (metadata closed, private ranges
// need a rule) applies to the browser exactly as it does to a shell.
func audit360Gate(target string) (owaspGateOutcome, error) {
	return owaspGate(authz.OpScan, target, "")
}

// audit360Audit appends the decision to the dashboard's audit log — the same
// hash-chained file the CLI writes.
func audit360Audit(e authz.Entry) error {
	return owaspAudit(e)
}

func (s *Server) handleAudit360Start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAudit360JSON(w, http.StatusMethodNotAllowed, audit360.StartResponse{OK: false, Error: "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, audit360.StartResponse{OK: false, Error: "cross-origin requests are not allowed"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, audit360MaxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req audit360.StartRequest
	if err := dec.Decode(&req); err != nil {
		writeAudit360JSON(w, http.StatusBadRequest, audit360.StartResponse{OK: false, Error: "invalid JSON body: " + err.Error()})
		return
	}

	demoURL := s.demoStoreTargetURL()
	// Single-operator open-core: local unauthenticated dashboard keeps local
	// operator behavior; authenticated remote mode does not grant enterprise admin bypass.
	adminBypass := s.authMiddleware == nil
	target, maxDur, mode, err := audit360.ValidateStartRequest(req, demoURL, adminBypass)
	if err != nil {
		msg := err.Error()
		code := http.StatusForbidden
		switch {
		case strings.Contains(msg, "mode must be"):
			code = http.StatusBadRequest
		case strings.Contains(msg, "target_url") && (strings.Contains(msg, "required") || strings.Contains(msg, "valid") || strings.Contains(msg, "credentials") || strings.Contains(msg, "too long")):
			code = http.StatusBadRequest
		case strings.Contains(msg, "admin mode is not permitted") || strings.Contains(msg, "authorized confirmation"):
			code = http.StatusForbidden
		}
		writeAudit360JSON(w, code, audit360.StartResponse{OK: false, Error: msg})
		return
	}

	// Authorization: the 360° audit sends traffic at the target (a load test in
	// standard mode), so the browser path must not be a bypass of the check the
	// CLI runs. The gate is the class-based boundary: instance metadata is
	// always closed, and private, link-local, CGNAT, multicast and reserved
	// targets need an explicit rule. The decision is written to the same
	// hash-chained audit trail as CLI and OWASP scans, allowed or denied.
	decision, gerr := audit360Gate(target)
	if gerr != nil {
		code, msg := gateHTTPError(gerr)
		writeAudit360JSON(w, code, audit360.StartResponse{OK: false, Error: msg})
		return
	}
	auditErr := audit360Audit(authz.Entry{
		Action:  authz.OpScan.String(),
		Targets: []string{target},
		Actor:   auditActor(r.Context()),
		IPs:     decision.IPs,
		Class:   decision.Class,
		Allowed: decision.Allowed,
		Rule:    decision.Rule,
		Reason:  decision.Reason,
		Argv:    []string{"Sift dashboard", "POST /api/audit-360"},
	})
	if !decision.Allowed {
		// Deny is the safe action, so a broken audit trail must not turn a
		// refusal into a run — but say so, because the trail is now incomplete.
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		writeAudit360JSON(w, http.StatusForbidden, audit360.StartResponse{OK: false, Error: reason})
		return
	}
	if auditErr != nil {
		// Fail closed: an allowed run that cannot be recorded is not an
		// authorized run.
		writeAudit360JSON(w, http.StatusInternalServerError,
			audit360.StartResponse{OK: false, Error: "cannot record the authorization decision: " + auditErr.Error()})
		return
	}

	mgr := s.ensureAudit360Manager()
	// Re-apply the gate decision at dial time: the socket may resolve the target
	// to a different class than the gate did, so audit360's scan, engine and
	// OWASP dials must carry the same class boundary the gate approved.
	jobID, err := mgr.StartWithControl(context.Background(), target, maxDur, demoURL, mode, authz.DialControl(decision.ClassValue))
	if err != nil {
		writeAudit360JSON(w, http.StatusInternalServerError, audit360.StartResponse{OK: false, Error: "failed to start audit"})
		return
	}
	writeAudit360JSON(w, http.StatusAccepted, audit360.StartResponse{
		OK:        true,
		JobID:     jobID,
		StatusURL: "/api/audit-360/status?job_id=" + jobID,
		StreamURL: "/api/audit-360/stream?job_id=" + jobID,
	})
}

func (s *Server) handleAudit360Status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "job_id is required"})
		return
	}
	mgr := s.ensureAudit360Manager()
	st, ok := mgr.Get(jobID)
	if !ok {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "job not found"})
		return
	}
	// The polling fallback asks for the live events it has not seen yet. A bad
	// cursor is ignored (treated as 0) rather than failing the status request.
	if raw := strings.TrimSpace(r.URL.Query().Get("after")); raw != "" {
		if seq, perr := strconv.ParseUint(raw, 10, 64); perr == nil {
			st.Events, _ = mgr.LiveSince(jobID, seq)
		}
	}
	// Live revocation view: the sealed report is frozen at seal time, so a
	// revocation after completion must be resolved here or status keeps
	// presenting the report as active. Copy before enriching — the
	// manager's report pointer is shared and treated as immutable.
	out := *st
	if st.Report != nil {
		rep := audit360ReportWithLiveRevocation(st.Report)
		out.Report = rep
		rs := dashboardAudit360RevocationStatus(rep)
		out.Revoked = rs.Revoked
		out.Status = rs.Status
		out.RevocationReason = rs.Reason
		out.RevokedAt = rs.RevokedAt
		out.RevocationLogged = rs.Logged
		out.RevocationProofVerified = rs.ProofVerified
		s.lastMu.Lock()
		s.lastAudit360 = rep
		s.lastMu.Unlock()
	}
	writeAudit360JSON(w, http.StatusOK, &out)
}

func (s *Server) handleAudit360Stream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "job_id is required"})
		return
	}
	mgr := s.ensureAudit360Manager()
	ch, cancelSub, ok := mgr.Subscribe(jobID)
	if !ok {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "job not found"})
		return
	}
	defer cancelSub()

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Initial comment to establish stream promptly.
	_, _ = fmt.Fprintf(w, ": ok\n\n")
	flusher.Flush()

	// Replay what a reconnecting client missed. EventSource sends the last
	// "id:" back as Last-Event-ID; a manual reconnect can use ?after=.
	after := uint64(0)
	if raw := strings.TrimSpace(r.URL.Query().Get("after")); raw != "" {
		if seq, perr := strconv.ParseUint(raw, 10, 64); perr == nil {
			after = seq
		}
	} else if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		if seq, perr := strconv.ParseUint(raw, 10, 64); perr == nil {
			after = seq
		}
	}
	if backlog, found := mgr.LiveSince(jobID, after); found {
		for _, ev := range backlog {
			writeAudit360SSE(w, audit360.Event{Type: ev.Type, Live: &ev})
		}
		flusher.Flush()
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			writeAudit360SSE(w, ev)
			flusher.Flush()
			if ev.Type == "completed" || ev.Type == "failed" {
				return
			}
		case <-keepalive.C:
			_, _ = fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

// writeAudit360SSE writes one SSE frame. Live events carry their sequence as
// the frame id, which is what makes Last-Event-ID replay work.
func writeAudit360SSE(w io.Writer, ev audit360.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	if ev.Live != nil && ev.Live.Seq > 0 {
		_, _ = fmt.Fprintf(w, "id: %d\n", ev.Live.Seq)
	}
	_, _ = fmt.Fprintf(w, "event: %s\n", ev.Type)
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
}

func writeAudit360JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleAudit360Verify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, audit360MaxBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unable to read body"})
		return
	}
	var wrapped struct {
		Report *audit360.Audit360Report `json:"report"`
	}
	var report *audit360.Audit360Report
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Report != nil && strings.TrimSpace(wrapped.Report.CertificateID) != "" {
		report = wrapped.Report
	} else {
		var direct audit360.Audit360Report
		if err := json.Unmarshal(raw, &direct); err == nil && strings.TrimSpace(direct.CertificateID) != "" {
			report = &direct
		}
	}
	if report == nil {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body; expected {\"report\": <audit360 report>} or a raw audit360 report"})
		return
	}
	check, err := audit360.VerifyReport(report, "")
	// Revocation via the shared resolver: embedded and stored proofs are
	// tried independently (an invalid embedded proof must not mask a
	// valid stored one), with the local mark as fallback.
	revStatus := dashboardAudit360RevocationStatus(report)
	revoked := revStatus.Revoked
	revocationReason := revStatus.Reason
	if revStatus.ProofError != "" && !revStatus.ProofVerified {
		log.Printf("dashboard: audit360 revocation proof ignored: %s", shared.LogSafe(revStatus.ProofError))
	}
	_ = check

	// Transparency: same second axis as the CLI. A valid seal is not enough
	// when a log exists or the operator requires one.
	tr := s.transparencyConfig()
	var trStatus transparency.Status
	if payload, perr := audit360.SealPayload(report); perr != nil {
		log.Printf("dashboard: audit360 seal payload: %v", perr)
	} else if st, terr := tr.Check(payload); terr != nil {
		log.Printf("dashboard: transparency check: %v", terr)
	} else {
		trStatus = st
	}
	trOK := tr.OK(trStatus)
	resp := map[string]any{
		"ok":                        err == nil && trOK && !revoked,
		"valid":                     err == nil && trOK && !revoked,
		"revoked":                   revoked,
		"status":                    revStatus.Status,
		"revocation_logged":         revStatus.Logged,
		"revocation_proof_verified": revStatus.ProofVerified,
		"certificate_id":            report.CertificateID,
		"target_url":                report.TargetURL,
		"risk_level":                report.RiskLevel,
		"resilience_score":          report.ResilienceScore,
		"timestamp":                 report.Timestamp,
		"raw_evidence_hash":         report.RawEvidenceHash,
	}
	if check != nil {
		resp["signer_key"] = check.SignerKey
		resp["fingerprint"] = check.Fingerprint
		resp["signed"] = check.Signed
		resp["reason"] = check.Reason
	}
	if trStatus.Present || tr.Enabled || tr.Require {
		resp["transparency"] = map[string]any{
			"present":   trStatus.Present,
			"anchored":  trStatus.Anchored,
			"verified":  trStatus.Verified,
			"index":     trStatus.Index,
			"tree_size": trStatus.TreeSize,
			"required":  tr.Require,
			"status":    trStatus.Describe(),
		}
	}
	if revStatus.RevokedAt != "" {
		resp["revoked_at"] = revStatus.RevokedAt
	}
	if revStatus.ProofError != "" && !revStatus.ProofVerified {
		resp["revocation_error"] = revStatus.ProofError
	}
	if revoked {
		resp["reason"] = revocationReason
	}
	if err != nil {
		resp["error"] = err.Error()
	} else if !trOK {
		resp["error"] = "report is not anchored in the transparency log (required)"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleAudit360ByCertificate returns the audit360 job/report associated with a
// given certificate ID. Used by the verify page to cross-link certificate
// verification with its source 360° audit report.
func (s *Server) handleAudit360ByCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	certID := strings.TrimSpace(r.URL.Query().Get("certificate_id"))
	if certID == "" {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "certificate_id is required"})
		return
	}
	mgr := s.ensureAudit360Manager()
	jobID := mgr.FindJobIDByCertificateID(certID)
	if jobID == "" {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "no audit360 job found for certificate " + certID})
		return
	}
	st, ok := mgr.Get(jobID)
	if !ok {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "audit360 job not found"})
		return
	}
	rep := audit360ReportWithLiveRevocation(st.Report)
	rs := dashboardAudit360RevocationStatus(rep)
	writeAudit360JSON(w, http.StatusOK, map[string]any{
		"ok":                        true,
		"job_id":                    jobID,
		"certificate_id":            certID,
		"state":                     st.State,
		"revoked":                   rs.Revoked,
		"revocation_status":         rs.Status,
		"revocation_reason":         rs.Reason,
		"revoked_at":                rs.RevokedAt,
		"revocation_logged":         rs.Logged,
		"revocation_proof_verified": rs.ProofVerified,
		"report":                    rep,
	})
}

func (s *Server) handleAudit360Download(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "job_id is required"})
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json", "signed-json", "html", "pdf", "zip", "evidence-pack", "pack":
	default:
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unsupported format (use json, html, pdf, or zip)"})
		return
	}
	mgr := s.ensureAudit360Manager()
	st, ok := mgr.Get(jobID)
	if !ok {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "job not found"})
		return
	}
	if st.Report == nil {
		msg := "report is not available yet (job state: " + st.State + ")"
		if st.State == "failed" || st.State == "cancelled" {
			msg = "report is not available (job state: " + st.State + ")"
		}
		writeAudit360JSON(w, http.StatusConflict, map[string]any{"ok": false, "error": msg})
		return
	}
	report := st.Report
	certID := strings.TrimSpace(report.CertificateID)
	if certID == "" {
		certID = "report"
	}
	safeID := sanitizeAudit360DownloadID(certID)
	base := "sift-audit360-signed-" + safeID

	// Embed the portable proof in every exported form. A JSON download may
	// anchor first (when transparency is on); HTML/PDF only reuse an existing
	// anchor so rendering a document never grows the log.
	report, anchorIdx := s.audit360WithTransparency(report, format == "json" || format == "signed-json")
	if anchorIdx >= 0 {
		w.Header().Set("X-Audit360-Anchor", strconv.FormatInt(anchorIdx, 10))
	}

	switch format {
	case "json", "signed-json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, base))
		payload := map[string]any{"job_id": st.JobID, "state": st.State, "report": report}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return
	case "html":
		doc := audit360.RenderHTML(report)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// The report is offered as a download, so keep it in a sandbox with no
		// scripts, forms or downloads even if a browser opens it inline.
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.html"`, base))
		// #nosec G705 -- RenderHTML escapes every report-derived value with
		// html.EscapeString (internal/audit360/document.go); styles and class
		// names are fixed literals. The sandbox header above is a second layer.
		_, _ = w.Write([]byte(doc))
		return
	case "pdf":
		b, err := audit360.RenderPDF(report)
		if err != nil {
			writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "failed to render pdf"})
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pdf"`, base))
		// #nosec G705 -- the taint rule flags any write of a rendered artifact,
		// but RenderPDF builds bytes with a pure-Go PDF writer (no browser, no
		// HTML, no JavaScript), so this is a binary download, not a web response.
		_, _ = w.Write(b)
		return
	case "zip", "evidence-pack", "pack":
		b, err := buildAudit360EvidencePack(st.JobID, st.State, report)
		if err != nil {
			writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "failed to build evidence pack"})
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-evidence-pack.zip"`, base))
		_, _ = w.Write(b)
		return
	default:
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unsupported format (use json, html, pdf, or zip)"})
		return
	}
}

func sanitizeAudit360DownloadID(s string) string {
	if s == "" {
		return "report"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "report"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// anchorAudit360 anchors a sealed report in the transparency log, cosigns the
// tree head when witness mode is on and returns the portable bundle. A nil
// bundle with a nil error means transparency is disabled, so the live stream can
// say that instead of pretending to anchor.
func (s *Server) anchorAudit360(report *audit360.Audit360Report) (*translog.Bundle, error) {
	tr := s.transparencyConfig()
	if !tr.Enabled {
		return nil, nil
	}
	payload, err := audit360.SealPayload(report)
	if err != nil {
		return nil, err
	}
	idx, _, anchored, err := tr.Anchor("audit360", report.CertificateID, payload)
	if err != nil {
		return nil, err
	}
	if !anchored {
		return nil, nil
	}
	if _, _, cerr := tr.Cosign(); cerr != nil {
		log.Printf("dashboard: witness cosign: %v", cerr)
	}
	b, berr := tr.Bundle(idx)
	if berr != nil {
		return nil, berr
	}
	return &b, nil
}

// audit360WithTransparency returns a copy of report carrying an embedded
// bundle when it is anchored, plus the stored signed revocation proof when
// one exists and verifies. With anchorIfEnabled and transparency on, it
// anchors the sealed report first so the exported file is self-verifying.
// It never mutates the manager's report.
//
// The revocation attach used to live only on the transparency-success
// path: with transparency off (or no anchor yet) exports carried no proof
// even for a revoked report, so the downloaded HTML/PDF still read
// "active". The proof now attaches on every path.
func (s *Server) audit360WithTransparency(report *audit360.Audit360Report, anchorIfEnabled bool) (*audit360.Audit360Report, int64) {
	if report == nil {
		return report, -1
	}
	out := audit360ReportWithLiveRevocation(report)
	tr := s.transparencyConfig()
	payload, err := audit360.SealPayload(report)
	if err != nil {
		log.Printf("dashboard: audit360 seal payload: %v", err)
		return out, -1
	}
	b, ok, err := tr.Embed(payload)
	if err != nil {
		log.Printf("dashboard: audit360 bundle: %v", err)
	}
	if !ok && anchorIfEnabled && tr.Enabled {
		idx, _, did, aerr := tr.Anchor("audit360", report.CertificateID, payload)
		if aerr != nil {
			log.Printf("dashboard: anchor audit360 report: %v", aerr)
		} else if did {
			if _, _, cerr := tr.Cosign(); cerr != nil {
				log.Printf("dashboard: witness cosign: %v", cerr)
			}
			if bb, berr := tr.Bundle(idx); berr != nil {
				log.Printf("dashboard: audit360 bundle: %v", berr)
			} else {
				b, ok = bb, true
			}
		}
	}
	if !ok {
		return out, -1
	}
	out.Transparency = &b
	return out, b.LeafIndex
}

// handleAudit360Revoke signs and stores a revocation for a sealed report.
// Body: {"certificate_id": "...", "reason": "..."}.
func (s *Server) handleAudit360Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAudit360JSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, audit360MaxBody)
	var req struct {
		CertificateID string `json:"certificate_id"`
		Reason        string `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body"})
		return
	}
	req.CertificateID = strings.TrimSpace(req.CertificateID)
	if req.CertificateID == "" {
		writeAudit360JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "certificate_id is required"})
		return
	}
	if !s.checkPermission(authz.OpCertRevoke, "audit360", "") {
		writeAudit360JSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "missing permission for report revocation"})
		return
	}
	mgr := s.ensureAudit360Manager()
	jobID := mgr.FindJobIDByCertificateID(req.CertificateID)
	if jobID == "" {
		writeAudit360JSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "no audit report with that certificate id"})
		return
	}
	st, ok := mgr.Get(jobID)
	if !ok || st.Report == nil {
		writeAudit360JSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "report is not available"})
		return
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(audit360SigningKeyPath())
	if err != nil {
		writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "unable to load the signing key"})
		return
	}
	// A revocation statement only counts when signed by the key that
	// sealed the report. Signing with a different (e.g. freshly created
	// persistent) key would store a proof every verifier rejects while
	// the endpoint claims success — refuse honestly instead.
	if signer := audit360.SignerPublicKey(st.Report); !strings.EqualFold(hex.EncodeToString(kp.Public), signer) {
		writeAudit360JSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "report was sealed with a different key; a signed revocation is unavailable"})
		return
	}
	payload, err := audit360.SealPayload(st.Report)
	if err != nil {
		writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "unable to compute the seal payload"})
		return
	}
	stmt, err := revocation.Sign(kp, "audit360", req.CertificateID, payload, req.Reason, time.Now())
	if err != nil {
		writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "unable to sign the revocation"})
		return
	}
	p := revocation.Proof{Statement: stmt}
	tr := s.transparencyConfig()
	if tr.Enabled {
		if idx, _, did, aerr := tr.Anchor("revocation", req.CertificateID, stmt.Marshal()); aerr != nil {
			log.Printf("dashboard: anchor audit360 revocation: %v", aerr)
		} else if did {
			if _, _, cerr := tr.Cosign(); cerr != nil {
				log.Printf("dashboard: witness cosign: %v", cerr)
			}
			if b, berr := tr.Bundle(idx); berr != nil {
				log.Printf("dashboard: audit360 revocation bundle: %v", berr)
			} else {
				p.Bundle = &b
			}
		}
	}
	if err := certStoreStoreRevocation(req.CertificateID, &p); err != nil {
		writeAudit360JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "unable to store the revocation"})
		return
	}
	writeAudit360JSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": true, "certificate_id": req.CertificateID, "logged": p.Logged()})
}

// verifyAudit360Revocation checks a signed revocation against the report's own
// signer key.
func verifyAudit360Revocation(report *audit360.Audit360Report, signerKeyHex string, p *revocation.Proof) (bool, string) {
	payload, err := audit360.SealPayload(report)
	if err != nil {
		return false, err.Error()
	}
	pub, err := hex.DecodeString(signerKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false, "report signer key is malformed"
	}
	if err := p.Verify("audit360", report.CertificateID, payload, ed25519.PublicKey(pub), nil, nil); err != nil {
		return false, err.Error()
	}
	reason := p.Statement.Reason
	if reason == "" {
		reason = "report has been revoked"
	}
	return true, reason
}

// audit360RevocationStatus is the dashboard's live revocation view of a
// sealed report (the report JSON itself is frozen at seal time).
type audit360RevocationStatus struct {
	Revoked       bool
	Status        string // "active" | "revoked"
	Reason        string
	RevokedAt     string
	Logged        bool
	ProofVerified bool
	ProofError    string
	Source        string
}

// dashboardAudit360RevocationStatus resolves live status: the local mark
// is authoritative inside this dashboard; a signed proof (embedded or
// stored) counts only after it verifies against the report's own signer.
func dashboardAudit360RevocationStatus(report *audit360.Audit360Report) audit360RevocationStatus {
	st := audit360RevocationStatus{Status: "active"}
	if report == nil {
		return st
	}
	snap := certStoreRevocationSnapshot(report.CertificateID)
	st.Reason = snap.Reason
	st.RevokedAt = snap.RevokedAt
	if snap.LocalRevoked {
		st.Revoked = true
		st.Status = "revoked"
		st.Source = "local_store"
	}
	signer := audit360.SignerPublicKey(report)
	candidates := []*revocation.Proof{report.Revocation, snap.Proof}
	for i, p := range candidates {
		if p == nil {
			continue
		}
		if i == 1 && candidates[0] == p {
			continue
		}
		if ok, reason := verifyAudit360Revocation(report, signer, p); ok {
			st.Revoked = true
			st.Status = "revoked"
			st.ProofVerified = true
			st.Source = "signed_proof"
			st.Logged = p.Logged()
			st.ProofError = ""
			if p.Statement.Reason != "" {
				st.Reason = p.Statement.Reason
			} else if reason != "" {
				st.Reason = reason
			}
			if p.Statement.RevokedAt != "" {
				st.RevokedAt = p.Statement.RevokedAt
			}
			break
		} else if st.ProofError == "" {
			st.ProofError = reason
		}
	}
	if st.Revoked && st.Reason == "" {
		st.Reason = "report has been revoked"
	}
	return st
}

// audit360ReportWithLiveRevocation returns a copy of report carrying the
// stored signed revocation proof when one exists and verifies. It never
// mutates the manager's immutable report.
func audit360ReportWithLiveRevocation(report *audit360.Audit360Report) *audit360.Audit360Report {
	if report == nil {
		return nil
	}
	out := *report
	if stored := certStoreRevocationProof(report.CertificateID); stored != nil && stored != report.Revocation {
		if ok, _ := verifyAudit360Revocation(report, audit360.SignerPublicKey(report), stored); ok {
			out.Revocation = stored
		}
	}
	return &out
}
