package dashboard

// shield_status.go - telemetry from the inline API protection gateway.
//
// `sift shield` is a separate process (a reverse proxy in front of the
// bank's API), so the dashboard cannot read its memory. The gateway
// publishes its counters to a small JSON file on every tick and the
// dashboard serves that snapshot. When the gateway is not running the file
// is absent or stale-marked, and the console shows zeros with running:false
// instead of inventing traffic.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/shield"
)

// shieldStatusPath resolves the published status file. SIFT_SHIELD_STATUS
// lets a deployment point both processes somewhere other than SIFT_HOME.
func shieldStatusPath() string {
	if p := os.Getenv("SIFT_SHIELD_STATUS"); p != "" {
		return p
	}
	return filepath.Join(authz.ConfigHome(), "shield-status.json")
}

// handleShieldStatus serves GET /api/shield/status: the gateway counters the
// CISO console renders. Read-only and side-effect free.
func (s *Server) handleShieldStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "GET required"})
		return
	}
	st, ok := shield.ReadStatus(shieldStatusPath())
	if !ok {
		st = shield.Status{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(st)
}
