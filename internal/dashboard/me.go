package dashboard

import (
	"net/http"

	"github.com/asadbekabdulboqiyev/sift/internal/rbac"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

// handleMe reports the authenticated caller's own identity. It is intentionally
// available to any authenticated principal (the RBAC middleware exempts this
// path) because it reveals only the caller's own subject and roles, never other
// principals or control-plane state.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	subject, roles, ok := PrincipalAndRolesFromContext(r.Context())
	if !ok {
		// Local/unauthenticated mode: the dashboard runs without auth and no
		// principal is in the context. Report an honest local identity and never
		// invent roles or permissions.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]any{
			"subject":      "local",
			"roles":        []string{},
			"rbac_enabled": false,
		})
		return
	}

	outRoles := roles
	if outRoles == nil {
		outRoles = []string{}
	}
	resp := map[string]any{
		"subject":      subject,
		"roles":        outRoles,
		"rbac_enabled": s.rbacEnabled,
	}
	if tenantID := tenant.FromContext(r.Context()); tenantID != "" {
		resp["tenant"] = tenantID
	}
	if s.rbacEnabled {
		if s.permissionReporter != nil {
			// Report exactly what the enforcing middleware would grant, so the UI
			// and the server can never disagree (explicit role-permission config
			// overrides built-in defaults in rbacAllowed).
			perms := s.permissionReporter(subject, roles)
			if perms == nil {
				perms = []string{}
			}
			resp["permissions"] = perms
		}
		// When no reporter is wired we omit permissions rather than guessing;
		// the RBAC flag still tells the client enforcement is active.
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, resp)
}

// meKnownPermissions is the fixed set of permission constants the /api/me
// response may report. Derived from the rbac package constants so the list
// stays aligned with the permission model.
var meKnownPermissions = []string{
	rbac.PermRun,
	rbac.PermView,
	rbac.PermAdmin,
	rbac.PermAuditRead,
}
