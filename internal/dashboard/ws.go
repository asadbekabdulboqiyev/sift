package dashboard

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Per-connection budget for the expensive gated run commands (start/stop).
// Each socket is one dashboard tab, so the bucket is a local variable in
// handleWebSocket: only the read loop touches it, which means no Server field,
// no shared state and no new locks (and therefore no new races).
//
// Sizing: capacity 16 with a 1 token/second refill. 16 is deliberately above
// the burst the existing unsafe-target test sends on one socket (11 denied
// starts plus a stop), and far above anything a human clicking start/stop can
// produce, so normal dashboards are never throttled. The refill lets a
// legitimate operator recover without reconnecting, while a script flooding
// start cannot keep the policy gate and its audit fsync busy indefinitely.
const (
	wsRunCommandBurst   = 16
	wsRunCommandRefill  = 1 // tokens replenished per second
	wsRunCommandLimited = "too many run commands; slow down"
)

// runCommandBudget is a lazy token bucket: tokens are added only when a
// command arrives, based on wall-clock time since the last check.
type runCommandBudget struct {
	tokens float64
	last   time.Time
}

func newRunCommandBudget(now time.Time) runCommandBudget {
	return runCommandBudget{tokens: wsRunCommandBurst, last: now}
}

// allow consumes one token when a run command is within budget. It does not
// drive the token count below zero, so a denied command does not accumulate
// debt that would delay an operator's recovery after the burst stops.
func (b *runCommandBudget) allow(now time.Time) bool {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * wsRunCommandRefill
		if b.tokens > wsRunCommandBurst {
			b.tokens = wsRunCommandBurst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// A browser always sends Origin on a WebSocket handshake. Accepting one
	// from another site would let that page open a socket to this dashboard
	// (cross-site WebSocket hijacking), so it is refused before the upgrade.
	if !sameOrigin(r) {
		http.Error(w, "cross-origin websocket is not allowed", http.StatusForbidden)
		return
	}
	// Cap concurrent sockets so a flood of tabs cannot exhaust descriptors,
	// memory or goroutines on the host running the dashboard.
	select {
	case s.wsSem <- struct{}{}:
	default:
		http.Error(w, "too many websocket connections", http.StatusServiceUnavailable)
		return
	}
	defer func() { <-s.wsSem }()

	conn, err := s.upgrader.Upgrade(w, r, nil) // nosemgrep: go.gorilla.security.audit.websocket-missing-origin-check.websocket-missing-origin-check -- the Upgrader's CheckOrigin is sameOrigin (server.go) and the request is checked above
	if err != nil {
		return
	}

	s.mu.Lock()
	s.clients[conn] = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, conn)
		s.mu.Unlock()
		s.removeWSWriteLock(conn)
		_ = conn.Close()
	}()

	// Bound the frame size so a malicious peer cannot stream an unbounded
	// message into memory.
	conn.SetReadLimit(wsReadLimit)

	// Ping watchdog: WriteControl is safe to call concurrently with the
	// read loop and the broadcast writer. Browser pongs keep the read
	// deadline rolling for idle-but-alive dashboards.
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(wsPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
					return
				}
			}
		}
	}()

	// Send initial state
	s.mu.RLock()
	initMsg, _ := json.Marshal(map[string]interface{}{
		"type":    "init",
		"state":   s.runState,
		"history": s.history,
	})
	s.mu.RUnlock()
	_ = s.writeWS(conn, initMsg)

	// The upgrade passed the normal auth middleware, so the request context
	// carries the principal and roles for this socket. Capture it once: the
	// command loop below authorizes start/stop against the same tests:run
	// permission the HTTP start endpoint requires.
	cmdCtx := r.Context()

	// The command loop is the only reader of this bucket, so it needs no
	// synchronization. It is recreated for every connection: one client
	// exhausting its budget cannot affect any other dashboard tab.
	runBudget := newRunCommandBudget(time.Now())

	// Listen for commands
	for {
		// A stalled peer (partial frame, no pongs) is dropped after the
		// idle timeout; a live peer refreshes the deadline on every read.
		_ = conn.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var cmd struct {
			Type string                 `json:"type"`
			Args map[string]interface{} `json:"args,omitempty"`
		}
		if err := json.Unmarshal(msg, &cmd); err != nil {
			continue
		}
		// Only start/stop hit the expensive path (policy classification plus
		// audit fsync). Meter them here, before authorizeRunCommand, so a
		// burst from one client cannot burn that work. Other command types
		// are cheap and are not charged. A spent budget sends the same
		// command_error frame as an authorization denial and keeps reading:
		// the socket is never torn down over a rate-limit decision.
		if (cmd.Type == "start" || cmd.Type == "stop") && !runBudget.allow(time.Now()) {
			frame, _ := json.Marshal(map[string]interface{}{
				"type":    "command_error",
				"command": cmd.Type,
				"error":   wsRunCommandLimited,
			})
			_ = s.writeWS(conn, frame)
			continue
		}
		// A WebSocket start is the same privileged operation as POST
		// /api/run/start, but the upgrade only required tests:view. Gate every
		// command before dispatch so a viewer cannot drive the engine against
		// internal or metadata targets, and so no audit decision is skipped.
		if err := s.authorizeRunCommand(cmdCtx, cmd.Type, cmd.Args); err != nil {
			frame, _ := json.Marshal(map[string]interface{}{
				"type":    "command_error",
				"command": cmd.Type,
				"error":   err.Error(),
			})
			_ = s.writeWS(conn, frame)
			continue
		}
		if s.onCommand != nil {
			s.onCommand(cmd.Type, cmd.Args)
		}
	}
}

// --- Broadcast --------------------------------------------------------------

// wsWriteMutex is the per-connection write lock, reference-counted under
// Server.mu. The count matters: writeWS fetches the holder, drops Server.mu,
// then locks the holder — cleanup that simply deleted the map entry while a
// writer held the old mutex would hand the next writer a *second* mutex for
// the same connection, restoring the concurrent-WriteMessage panic this
// lock exists to prevent. Entries are therefore only deleted once marked
// removed AND drained to zero references.
type wsWriteMutex struct {
	mu      sync.Mutex
	refs    int  // guarded by Server.mu
	removed bool // guarded by Server.mu
}

// acquireWSWriteLock returns the connection's write holder and takes a
// reference the caller must release with releaseWSWriteLock.
func (s *Server) acquireWSWriteLock(c *websocket.Conn) *wsWriteMutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wsWrites == nil {
		s.wsWrites = make(map[*websocket.Conn]*wsWriteMutex)
	}
	h, ok := s.wsWrites[c]
	if !ok {
		h = &wsWriteMutex{}
		s.wsWrites[c] = h
	}
	h.refs++
	return h
}

func (s *Server) releaseWSWriteLock(c *websocket.Conn, h *wsWriteMutex) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h.refs--
	if h.refs <= 0 && h.removed {
		delete(s.wsWrites, c)
	}
}

// removeWSWriteLock marks the connection's holder removed; the map entry
// disappears once the last in-flight writer releases its reference.
func (s *Server) removeWSWriteLock(c *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.wsWrites[c]; ok {
		h.removed = true
		if h.refs <= 0 {
			delete(s.wsWrites, c)
		}
	}
}

// writeWS is the only path that writes a data frame to a dashboard client.
// gorilla/websocket panics on concurrent writes to one connection, and that
// panic happens in a broadcast goroutine, which takes the whole process down.
// Serializing here keeps one slow or contended writer from crashing the server.
func (s *Server) writeWS(c *websocket.Conn, msg []byte) error {
	h := s.acquireWSWriteLock(c)
	h.mu.Lock()
	// Bound every data write, including command_error frames sent after a
	// denied start. Without this a client that never reads could fill its
	// send buffer and wedge the read loop on the next denial, turning the
	// authorization feedback path into a new denial-of-service vector.
	// A timeout is treated like any other write error: broadcast drops the
	// client, and the command loop returns on its next read.
	err := c.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	if err == nil {
		err = c.WriteMessage(websocket.TextMessage, msg)
	}
	h.mu.Unlock()
	s.releaseWSWriteLock(c, h)
	return err
}

func (s *Server) broadcast() {
	s.mu.RLock()
	snap := s.snapshot
	clients := make([]*websocket.Conn, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.RUnlock()

	msg, err := json.Marshal(map[string]interface{}{
		"type": "snapshot",
		"data": snap,
	})
	if err != nil {
		return
	}

	var dead []*websocket.Conn
	for _, c := range clients {
		if err := s.writeWS(c, msg); err != nil {
			dead = append(dead, c)
		}
	}

	if len(dead) > 0 {
		s.mu.Lock()
		for _, c := range dead {
			delete(s.clients, c)
		}
		s.mu.Unlock()
		for _, c := range dead {
			_ = c.Close()
			s.removeWSWriteLock(c)
		}
	}
}

func (s *Server) broadcastRunState() {
	s.mu.RLock()
	state := s.runState
	clients := make([]*websocket.Conn, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.RUnlock()

	msg, err := json.Marshal(map[string]interface{}{
		"type": "run_state",
		"data": state,
	})
	if err != nil {
		return
	}

	var dead []*websocket.Conn
	for _, c := range clients {
		if err := s.writeWS(c, msg); err != nil {
			dead = append(dead, c)
		}
	}

	if len(dead) > 0 {
		s.mu.Lock()
		for _, c := range dead {
			delete(s.clients, c)
		}
		s.mu.Unlock()
		for _, c := range dead {
			_ = c.Close()
			s.removeWSWriteLock(c)
		}
	}
}
