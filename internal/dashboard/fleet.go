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
	"encoding/json"
	"net/http"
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

// fleetSignals collects what the console already knows.
func (s *Server) fleetSignals() bankfleet.Signals {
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
	if s.fleetAudit != nil {
		sig.AuditResults = map[string]bankfleet.AuditResult{}
		sig.DLPMatches = map[string]int{}
		for _, res := range s.fleetAudit.Results {
			sig.AuditResults[res.ServiceID] = res
			sig.DLPMatches[res.ServiceID] = res.DLPMatches
		}
	}
	s.fleetMu.Unlock()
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
	rows := bankfleet.Evaluate(reg, s.fleetSignals())
	out := map[string]any{"ok": true, "services": rows, "count": len(rows)}
	s.fleetMu.Lock()
	if s.fleetAudit != nil {
		out["audit"] = s.fleetAudit
	}
	s.fleetMu.Unlock()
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
	writeFleetJSON(w, http.StatusOK, map[string]any{"ok": true, "audit": sum})
}

// writeFleetJSON writes one JSON answer with the console's no-store policy.
func writeFleetJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
