package dashboard

import "net/http"

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	subject, ok := PrincipalFromContext(r.Context())
	if !ok || subject == "" {
		subject = "local"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"subject":      subject,
		"roles":        []string{},
		"rbac_enabled": false,
		"mode":         "single-operator",
		"note":         "Multi-user RBAC/OIDC/SSO and enterprise admin governance are exclusive to AEGIS-CORE Enterprise.",
	})
}
