package dashboard

// fleet.go - the Bank Microservice Fleet API.
//
// GET  /api/fleet/status  the registry with per-service posture
// POST /api/fleet/audit   one bounded read-only audit of every configured service
//
// The posture is evidence: a grade comes from a sealed certificate or the last
// audit, the shield cell is the published gateway snapshot, and anything never
// measured renders as "-" instead of an invented pass.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/bankfleet"
	"github.com/asadbekabdulboqiyev/sift/internal/shield"
)

// fleetRegistryPath is the operator's registry overlay: $SIFT_HOME/fleet.json.
func fleetRegistryPath() string {
	return filepath.Join(authz.ConfigHome(), "fleet.json")
}

// fleetAuditPath is the persisted last audit: $SIFT_HOME/fleet-audit.json. It
// is the audit history: a dashboard restart keeps the grades it produced.
func fleetAuditPath() string {
	return filepath.Join(authz.ConfigHome(), "fleet-audit.json")
}

// fleetProbeBudget bounds the live probes a status request may run: the
// matrix stays interactive even when a bank service is dark.
const fleetProbeBudget = 800 * time.Millisecond

// loadPersistedFleetAudit reads the last audit from disk, or nil.
func loadPersistedFleetAudit() *bankfleet.AuditSummary {
	raw, err := os.ReadFile(fleetAuditPath()) // #nosec G304 -- fixed path under SIFT_HOME.
	if err != nil {
		return nil
	}
	var sum bankfleet.AuditSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		return nil
	}
	return &sum
}

// persistFleetAudit writes the audit atomically (temp file + rename) so a
// crash never leaves a truncated history file.
func persistFleetAudit(sum bankfleet.AuditSummary) error {
	raw, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(fleetAuditPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fleet-audit-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, fleetAuditPath())
}

// fleetSignals collects what the console already knows: the shield snapshot,
// certificate history, the last audit (in memory or persisted) and, when the
// caller probed, the live posture of this request.
func (s *Server) fleetSignals(live []bankfleet.AuditResult) bankfleet.Signals {
	st, ok := shield.ReadStatus(shieldStatusPath())
	if !ok {
		st = shield.Status{}
	}
	sig := bankfleet.Signals{
		ShieldRunning:  st.Running,
		ShieldMode:     st.Mode,
		ShieldPolicies: int(st.ActivePolicies),
	}
	if err := certStoreEnsure(); err == nil {
		for _, sum := range certStoreSummaries() {
			sig.Certificates = append(sig.Certificates, bankfleet.CertificateSignal{
				Target:   sum.Target,
				Grade:    sum.Grade,
				Status:   sum.Status,
				SignedAt: sum.SignedAt,
			})
		}
	}
	s.fleetMu.Lock()
	audit := s.fleetAudit
	s.fleetMu.Unlock()
	if audit == nil {
		audit = loadPersistedFleetAudit()
	}
	if audit != nil {
		sig.AuditResults = map[string]bankfleet.AuditResult{}
		sig.DLPMatches = map[string]int{}
		for _, res := range audit.Results {
			sig.AuditResults[res.ServiceID] = res
			sig.DLPMatches[res.ServiceID] = res.DLPMatches
		}
	}
	if len(live) > 0 {
		sig.Probes = make(map[string]bankfleet.AuditResult, len(live))
		for _, res := range live {
			sig.Probes[res.ServiceID] = res
		}
	}
	return sig
}

// handleFleetStatus serves GET /api/fleet/status.
func (s *Server) handleFleetStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeFleetJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	if !sameOrigin(r) {
		writeFleetJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	reg, err := bankfleet.LoadRegistry(fleetRegistryPath())
	if err != nil {
		writeFleetJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "fleet registry: " + err.Error()})
		return
	}
	// Fast live probes: TLS version/cipher, security headers and reachability
	// per configured service. They are read-only, parallel and bounded by a
	// short deadline; a dark service simply keeps its "-" evidence.
	probeCtx, cancel := context.WithTimeout(r.Context(), fleetProbeBudget)
	live := bankfleet.ProbeAll(probeCtx, &http.Client{Timeout: 2 * time.Second}, reg)
	cancel()
	rows := bankfleet.Evaluate(reg, s.fleetSignals(live))
	out := map[string]any{"ok": true, "services": rows, "count": len(rows)}
	s.fleetMu.Lock()
	audit := s.fleetAudit
	s.fleetMu.Unlock()
	if audit == nil {
		audit = loadPersistedFleetAudit()
	}
	if audit != nil {
		out["audit"] = audit
	}
	writeFleetJSON(w, http.StatusOK, out)
}

// handleFleetAudit serves POST /api/fleet/audit: one GET per configured
// service, scanned for cardholder and national-PII leakage.
func (s *Server) handleFleetAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeFleetJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	if !sameOrigin(r) {
		writeFleetJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	reg, err := bankfleet.LoadRegistry(fleetRegistryPath())
	if err != nil {
		writeFleetJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "fleet registry: " + err.Error()})
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	sum := bankfleet.Audit(r.Context(), client, reg)
	s.fleetMu.Lock()
	s.fleetAudit = &sum
	s.fleetMu.Unlock()
	if err := persistFleetAudit(sum); err != nil {
		log.Printf("fleet audit persist: %v", err)
	}
	writeFleetJSON(w, http.StatusOK, map[string]any{"ok": true, "audit": sum})
}

// writeFleetJSON writes one JSON answer with the console's no-store policy.
func writeFleetJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
