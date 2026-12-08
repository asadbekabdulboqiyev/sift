package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/adminlock"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.snapshot)
}

func (s *Server) handleRunAPI(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.runState)
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.history)
}

func (s *Server) handleStartRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "POST required"})
		return
	}
	// Simple-request CSRF defense: a browser cross-origin POST carries an
	// Origin header that will not match r.Host; non-browser clients (curl,
	// CLI tooling) send no Origin and stay allowed.
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBody)
	var runCfg RunConfig
	if err := json.NewDecoder(r.Body).Decode(&runCfg); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// Server-side validation (not just frontend): an empty/invalid target
	// must never silently start a run against a default URL.
	if strings.TrimSpace(runCfg.TargetURL) == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "target_url is required"})
		return
	}
	if u, err := url.Parse(runCfg.TargetURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "target_url must be an http(s) URL"})
		return
	}
	if runCfg.Users < 0 || runCfg.DurationSeconds < 0 || runCfg.RateLimit < 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "users, duration_seconds, and rate_limit must be non-negative"})
		return
	}
	if runCfg.Users > config.MaxUsers || runCfg.DurationSeconds > config.MaxDurationSeconds || runCfg.RateLimit > config.MaxRPS {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "users, duration_seconds, or rate_limit exceeds allowed maximum"})
		return
	}
	// The browser is not a back door around the CLI's authorization layer. The
	// shared gate applies the full OpLoadTest policy and audit trail here and on
	// the WebSocket command path, so neither entry point can pick a weaker
	// check. The default policy denies private, loopback, CGNAT, multicast and
	// reserved targets - not just metadata/link-local. An operator can still
	// authorize a specific target with a named ticket, exactly like the CLI.
	actor, _, _ := PrincipalAndRolesFromContext(r.Context())
	decision, err := authorizeRunTarget(runCfg.TargetURL, runCfg.Authorized, "POST /api/run/start", actor)
	if err != nil {
		// A failed check or an incomplete audit trail fails closed.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "authorization check failed or audit unavailable"})
		return
	}
	if !decision.Allowed {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": decision.Reason,
		})
		return
	}
	s.mu.RLock()
	running := s.runState != nil && s.runState.Status == "running"
	s.mu.RUnlock()
	if running {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "a run is already in progress"})
		return
	}
	// Honest success: with no command handler wired there is no host to
	// start anything, and reporting "started" would be a lie the UI then
	// waits on forever.
	if s.onCommand == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "no run handler installed"})
		return
	}
	// The bridge decodes the config as a JSON object (map), not as a typed
	// struct. Round-trip through JSON so browser overrides (target url,
	// users, duration, method) survive the hand-off to the engine bridge.
	raw, _ := json.Marshal(runCfg)
	asMap := map[string]interface{}{}
	_ = json.Unmarshal(raw, &asMap)
	s.onCommand("start", map[string]interface{}{"config": asMap})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

// refuseRunTarget classifies a load-test target and reports whether the
// dashboard must refuse to send traffic to it. Instance metadata is always
// refused (the admin unlock does not open it); link-local is refused unless an
// operator deliberately unlocked the admin bypass, matching owaspGate.
//
// Classification errors are returned separately from the refusal decision.
// Literal addresses and the well-known metadata hostnames classify without
// DNS, so the credential-theft destinations are still caught even when DNS is
// unavailable.
func refuseRunTarget(raw string) (authz.Class, string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tgt, err := authz.Classify(ctx, raw, nil)
	if err != nil {
		return authz.ClassPublic, "", false, fmt.Errorf("classify run target %q: %w", raw, err)
	}
	switch tgt.Class() {
	case authz.ClassMetadata:
		return tgt.Class(), tgt.Host, true, nil
	case authz.ClassLinkLocal:
		if adminlock.Active() {
			return tgt.Class(), tgt.Host, false, nil
		}
		return tgt.Class(), tgt.Host, true, nil
	}
	return tgt.Class(), tgt.Host, false, nil
}

// RunTargetClassStrict returns the approved class for a run target, or the
// classification error. This is the API launchers MUST use when installing an
// authz.DialControl: classification resolves a name once, but DNS may answer
// differently at dial time (rebinding to a private address or metadata), so
// the approved class is re-applied to the socket's actual address.
//
// A classification failure (malformed target, DNS error, timeout) is a hard
// error. Callers must refuse to start the run and must NOT install a
// DialControl built from a fallback class: "unknown" is not "public".
func RunTargetClassStrict(raw string) (authz.Class, error) {
	class, _, _, err := refuseRunTarget(raw)
	if err != nil {
		return authz.ClassPublic, err
	}
	return class, nil
}

// RunTargetClass is the backwards-compatible wrapper for tests and legacy
// callers that cannot handle an error. It keeps the historical ClassPublic
// fallback on classification failure; that fallback is fail-closed at the dial
// hook but hides resolution problems. Launchers must use RunTargetClassStrict
// instead so a classification failure prevents the run from starting.
func RunTargetClass(raw string) authz.Class {
	class, _, _, _ := refuseRunTarget(raw)
	return class
}

func (s *Server) handleStopRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "POST required"})
		return
	}
	// Same CSRF defense as start: cross-origin browser POSTs are rejected.
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBody)
	if s.onCommand == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "no run handler installed"})
		return
	}
	s.mu.RLock()
	running := s.runState != nil && s.runState.Status == "running"
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	if !running {
		// Nothing to stop: say so instead of claiming a stop happened.
		// The command is not forwarded — hosts treat a stray stop as a
		// no-op at best, and forwarding it can cancel a just-started run
		// that raced this check on the host side.
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "idle", "running": false})
		return
	}
	s.onCommand("stop", nil)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "stopping", "running": true})
}

// --- Demo store control plane ------------------------------------------------

// handleDemoStoreStatus reports whether the bundled VoltStore demo is up
// (and whether this dashboard spawned it).
func (s *Server) handleDemoStoreStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.store.Status())
}

// handleDemoStoreStart launches the VoltStore demo if nothing is listening yet,
// then reports the URL. Protection is OFF by default (toggle in store /admin).
// Non-browser clients (curl) and same-origin browser POSTs are allowed; cross-origin
// POSTs are rejected like every other mutating endpoint.
func (s *Server) handleDemoStoreStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "POST required"})
		return
	}
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	url, alreadyRunning, err := s.store.Start()
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	st := s.store.Status()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"url":             url,
		"already_running": alreadyRunning,
		"protection":      st["protection"],
	})
}

// handleDemoStoreStop shuts down the demo store only when this dashboard
// spawned it (a user-managed store is left running).
func (s *Server) handleDemoStoreStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "POST required"})
		return
	}
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	if err := s.store.Stop(); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}
