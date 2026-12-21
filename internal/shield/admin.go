package shield

// admin.go - the local enforcement API used by `sift autopilot`.
//
//	POST /api/shield/ban
//	Authorization: Bearer <SIFT_SHIELD_ADMIN_TOKEN>
//	{"client":"203.0.113.9","rule":"autopilot","reason":"confirmed SQLi"}
//
// The endpoint exists only when an admin token is configured: an unset token
// answers 404 (never "open"), a wrong token answers 401, and an accepted ban
// takes the exact same path as a detected attacker - including the kernel XDP
// sink. This is how a confirmed exploit becomes a zero-downtime virtual patch.

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// adminBanPath is the enforcement route.
const adminBanPath = "/api/shield/ban"

// handleAdmin serves /api/shield/*. It reports whether it handled the request.
func (g *Gateway) handleAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/shield/") {
		return false
	}
	if g.adminToken == "" || r.URL.Path != adminBanPath {
		http.NotFound(w, r)
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		token = r.Header.Get("X-Shield-Admin-Token")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(g.adminToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return true
	}
	var req struct {
		Client string `json:"client"`
		Rule   string `json:"rule"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return true
	}
	client := strings.TrimSpace(req.Client)
	if client == "" {
		http.Error(w, "client is required", http.StatusBadRequest)
		return true
	}
	rule := strings.TrimSpace(req.Rule)
	if rule == "" {
		rule = "admin"
	}
	if reason := strings.TrimSpace(req.Reason); reason != "" {
		rule += ":" + reason
	}
	newly := g.ban(client)
	if newly {
		// Same dispatch as a detected attacker: edge webhook, kernel sink,
		// SOC alert.
		g.dispatchBan(client, rule, "")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"banned":      true,
		"client":      client,
		"new":         newly,
		"ttl_seconds": int(g.banTTL.Seconds()),
	})
	return true
}
