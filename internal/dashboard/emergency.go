package dashboard

// emergency.go - the operator kill switch.
//
// During an active run the dashboard is the human control point. Latching the
// emergency stop refuses every new outbound dial of this process (the circuit
// breaker is consulted before the air-gap rule) until an operator resets it.
// /api/circuit reports the breaker and latch state for the top posture bar.

import (
	"net/http"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

// emergencyState is the JSON document of both endpoints.
type emergencyState struct {
	Stopped bool                  `json:"stopped"`
	Latched bool                  `json:"latched"`
	Circuit guard.CircuitSnapshot `json:"circuit"`
}

func currentEmergencyState() emergencyState {
	return emergencyState{
		Stopped: guard.EmergencyLatched(),
		Latched: guard.EmergencyLatched(),
		Circuit: guard.CurrentCircuit().Snapshot(),
	}
}

// handleEmergencyStop trips the kill switch (POST only).
func (s *Server) handleEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	guard.EmergencyStop()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, currentEmergencyState())
}

// handleCircuit reports the breaker state (GET only).
func (s *Server) handleCircuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, currentEmergencyState())
}
