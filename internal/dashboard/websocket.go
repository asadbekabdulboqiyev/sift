package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// --- WebSocket dashboard -----------------------------------------------------
const (
	websocketMaxRequestBody = 32 << 10
)

// WebSocketScanRequest is the POST body for /api/websocket/scan.
type WebSocketScanRequest struct {
	URL        string `json:"url"`
	Authorized string `json:"authorized,omitempty"`
}

// WebSocketScanResult is the /api/websocket/scan response.
type WebSocketScanResult struct {
	OK          bool     `json:"ok"`
	URL         string   `json:"url"`
	Connected   bool     `json:"connected"`
	Subprotocol string   `json:"subprotocol,omitempty"`
	Issues      []string `json:"issues,omitempty"`
	Messages    int      `json:"messages_sent,omitempty"`
	Duration    float64  `json:"duration_seconds"`
}

func websocketGate(target string) (owaspGateOutcome, error) {
	return owaspGate(authz.OpScan, target, "")
}

func websocketAudit(e authz.Entry) error { return owaspAudit(e) }

func (s *Server) handleWebSocketScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	select {
	case s.owaspSem <- struct{}{}:
	default:
		owaspWriteError(w, http.StatusConflict, "a scan is already running — wait for it to finish")
		return
	}
	defer func() { <-s.owaspSem }()

	r.Body = http.MaxBytesReader(w, r.Body, websocketMaxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req WebSocketScanRequest
	if err := dec.Decode(&req); err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		owaspWriteError(w, http.StatusBadRequest, "target is required")
		return
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Host == "" || (u.Scheme != "ws" && u.Scheme != "wss" && u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		owaspWriteError(w, http.StatusBadRequest, "url must be a valid ws(s)/http(s) URL without credentials")
		return
	}
	start := time.Now()

	decision, err := websocketGate(req.URL)
	if err != nil {
		owaspWriteError(w, http.StatusInternalServerError, "authorization policy error: "+err.Error())
		return
	}
	auditErr := websocketAudit(authz.Entry{Action: authz.OpScan.String(), Targets: []string{req.URL}, Actor: auditActor(r.Context()), IPs: decision.IPs, Class: decision.Class, Allowed: decision.Allowed, Rule: decision.Rule, Reason: decision.Reason, Argv: []string{"Sift dashboard", "POST /api/websocket/scan"}})
	if !decision.Allowed {
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "denied": true, "reason": reason})
		return
	}
	if auditErr != nil {
		owaspWriteError(w, http.StatusInternalServerError, "cannot record the authorization decision: "+auditErr.Error())
		return
	}

	result := scanner.TestWebSocketWithControl(context.Background(), req.URL, nil, authz.DialControl(decision.ClassValue))
	result.Duration = time.Since(start).Seconds()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(WebSocketScanResult{OK: true, URL: result.URL, Connected: result.Connected, Subprotocol: result.Subprotocol, Issues: result.Issues, Messages: result.Messages, Duration: result.Duration})
}
