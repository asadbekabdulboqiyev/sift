package dashboard

// auth_handlers.go — the unauthenticated identity endpoints.
//
//	POST /api/auth/ldap            {username, password} -> session
//	GET  /api/auth/saml/start      -> {redirect} (AuthnRequest to the IdP)
//	GET  /api/auth/saml/metadata   -> SP metadata XML
//	POST /api/auth/saml/acs       SAMLResponse -> session
//
// They are the only paths outside the auth middleware besides the ops
// endpoints, so each one does its own work:
//
//   - the rate limiter is applied by hand (the middleware is not in front);
//   - request bodies are bounded and JSON is strict;
//   - failures return a generic 401 and are logged without credentials:
//     an LDAP diagnostic or SAML reason can name a user or DN, and the
//     response is not the place for it;
//   - success returns a bearer session token in JSON, never a cookie, so
//     there is no ambient credential to abuse with CSRF.

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// maxAuthBody bounds a login request body.
const maxAuthBody = 64 << 10

// maxSAMLBody bounds a SAMLResponse POST.
const maxSAMLBody = 1 << 20

func (s *Server) handleAuthLDAP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a := s.auth
	if a == nil || a.cfg.SSO.LDAP == nil {
		http.Error(w, "LDAP is not configured", http.StatusNotFound)
		return
	}
	if !a.allowRequest(a.clientIP(r)) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	token, roles, expires, err := a.AuthenticateLDAP(r.Context(), req.Username, req.Password)
	if err != nil {
		log.Printf("dashboard: LDAP login failed: %s", shared.LogSafe(err.Error()))
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{
		"token":      token,
		"roles":      roles,
		"expires_at": expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAuthSAMLStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a := s.auth
	if a == nil || a.cfg.SSO.SAML == nil {
		http.Error(w, "SAML is not configured", http.StatusNotFound)
		return
	}
	if !a.allowRequest(a.clientIP(r)) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	redirect, err := a.BeginSAMLRequest(r.URL.Query().Get("relay"))
	if err != nil {
		log.Printf("dashboard: SAML AuthnRequest failed: %v", err)
		http.Error(w, "SAML request failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"redirect": redirect})
}

func (s *Server) handleAuthSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a := s.auth
	if a == nil {
		http.Error(w, "SAML is not configured", http.StatusNotFound)
		return
	}
	raw, err := a.samlMetadata()
	if err != nil {
		http.Error(w, "SAML is not configured", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(raw)
}

func (s *Server) handleAuthSAMLACS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a := s.auth
	if a == nil || a.cfg.SSO.SAML == nil {
		http.Error(w, "SAML is not configured", http.StatusNotFound)
		return
	}
	if !a.allowRequest(a.clientIP(r)) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	raw := r.PostFormValue("SAMLResponse")
	if raw == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	token, roles, expires, err := a.ConsumeSAMLResponse(raw)
	if err != nil {
		log.Printf("dashboard: SAML login failed: %v", err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{
		"token":      token,
		"roles":      roles,
		"expires_at": expires.UTC().Format(time.RFC3339),
	})
}
