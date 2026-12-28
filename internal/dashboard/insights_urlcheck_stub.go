package dashboard

import "net/http"

// handleURLCheckVerify is a compatibility endpoint for signed URL-safety verdict
// links. URL-safety verdict signing is not enabled in this build, so we return
// an explicit, non-500 verification failure response.
func (s *Server) handleURLCheckVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	writeJSON(w, map[string]any{
		"ok":     false,
		"errors": []string{"URL safety verdict verification is not enabled in this build"},
	})
}

// handleURLCheckVerdict returns not-found for stored URL-safety verdict IDs.
// This endpoint exists to keep the verify page flow deterministic (no 404/500).
func (s *Server) handleURLCheckVerdict(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// 200 with explicit error keeps browser verify flow deterministic and avoids noisy 404s.
	writeJSON(w, map[string]any{
		"ok":    false,
		"error": "signed URL verdict not found",
	})
}
