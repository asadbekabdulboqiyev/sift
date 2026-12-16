package dashboard

// certificate_status_list.go - the offline revocation status list.
//
// A certificate carries a revocation proof only after it was revoked and the
// proof was attached; offline, a reader otherwise cannot tell an active
// artifact from one that was never checked. This endpoint serves one
// issuer-signed snapshot of every locally revoked id, signed by the same
// sealing key that signs certificates: a verifier can carry it to an offline
// machine and say "not revoked as of <issued_at>" or "revoked" with no
// network. It is a snapshot, not a live oracle; the timestamp is signed.

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

func (s *Server) handleCertificateStatusList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeCertificateJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if err := certStoreEnsure(); err != nil {
		log.Printf("dashboard: certificate store unavailable: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "certificate store unavailable")
		return
	}
	kp, _, err := loadDashboardSealingKey()
	if err != nil {
		log.Printf("dashboard: load sealing key: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "unable to load the sealing key")
		return
	}
	list, err := revocation.SignStatusList(kp, revokedStoreIDs(), time.Now())
	if err != nil {
		log.Printf("dashboard: sign status list: %v", err)
		writeCertificateJSONError(w, http.StatusInternalServerError, "unable to sign the status list")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="sift-status-list.json"`)
	if err := json.NewEncoder(w).Encode(list); err != nil {
		log.Printf("dashboard: encode status list: %v", err)
	}
}
