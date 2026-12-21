package shield

// admin.go - the local enforcement API used by `sift autopilot`.
//
//	POST /api/shield/ban
//	Authorization: Bearer <SIFT_SHIELD_ADMIN_TOKEN>
//	{"client":"203.0.113.9","rule":"autopilot","reason":"confirmed SQLi"}
//
//	GET /api/shield/receipts?limit=50
//	Authorization: Bearer <SIFT_SHIELD_ADMIN_TOKEN>
//
// The endpoints exist only when an admin token is configured: an unset token
// answers 404 (never "open"), a wrong token answers 401, and an accepted ban
// takes the exact same path as a detected attacker - including the kernel XDP
// sink. This is how a confirmed exploit becomes a zero-downtime virtual patch.
//
// The receipts endpoint is what lets the autopilot patch a finding that
// carries no attacker address itself: the forensic receipts do carry the
// client IP, path and rule of every detected attack.

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	// adminBanPath is the enforcement route.
	adminBanPath = "/api/shield/ban"
	// adminReceiptsPath exposes the sealed forensic receipts (newest first).
	adminReceiptsPath = "/api/shield/receipts"
	// adminReceiptsDefault and adminReceiptsMax bound one read.
	adminReceiptsDefault = 50
	adminReceiptsMax     = 500
)

// handleAdmin serves /api/shield/*. It reports whether it handled the request.
func (g *Gateway) handleAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/shield/") {
		return false
	}
	if g.adminToken == "" {
		http.NotFound(w, r)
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
	switch r.URL.Path {
	case adminBanPath:
		g.adminBan(w, r)
	case adminReceiptsPath:
		g.adminReceipts(w, r)
	default:
		http.NotFound(w, r)
	}
	return true
}

// adminBan applies one ban through the same dispatch as a detected attacker.
func (g *Gateway) adminBan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Client string `json:"client"`
		Rule   string `json:"rule"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	client := strings.TrimSpace(req.Client)
	if client == "" {
		http.Error(w, "client is required", http.StatusBadRequest)
		return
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
}

// adminReceipts returns the sealed forensic receipts, newest first. They hold
// no secrets (no headers, bodies, tokens), only the client IP, path, rule and
// the tamper-evident hashes.
func (g *Gateway) adminReceipts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := adminReceiptsDefault
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > adminReceiptsMax {
		limit = adminReceiptsMax
	}
	all := g.Receipts()
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	out := make([]ForensicReceipt, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- { // newest first
		out = append(out, all[i])
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"receipts": out, "count": len(out)})
}
