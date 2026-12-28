package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

func TestEmergencyStopHandlers(t *testing.T) {
	t.Cleanup(func() {
		guard.ResetEmergencyStop()
		guard.SetCircuit(nil)
	})
	guard.ResetEmergencyStop()
	s := &Server{}

	// Cross-origin POST is refused and does not latch.
	req := httptest.NewRequest(http.MethodPost, "/api/emergency-stop", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Host = "dashboard.example"
	rec := httptest.NewRecorder()
	s.handleEmergencyStop(rec, req)
	if rec.Code != http.StatusForbidden || guard.EmergencyLatched() {
		t.Fatalf("cross-origin: %d latched=%v", rec.Code, guard.EmergencyLatched())
	}

	// Same-origin POST latches.
	req = httptest.NewRequest(http.MethodPost, "/api/emergency-stop", nil)
	rec = httptest.NewRecorder()
	s.handleEmergencyStop(rec, req)
	if rec.Code != http.StatusOK || !guard.EmergencyLatched() {
		t.Fatalf("stop: %d latched=%v", rec.Code, guard.EmergencyLatched())
	}
	var st emergencyState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.Stopped {
		t.Fatalf("stop body = %s (%v)", rec.Body.String(), err)
	}

	// GET reports the latched state.
	rec = httptest.NewRecorder()
	s.handleCircuit(rec, httptest.NewRequest(http.MethodGet, "/api/circuit", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.Latched {
		t.Fatalf("circuit body = %s (%v)", rec.Body.String(), err)
	}

	// DELETE clears the latch through the API (operator decision) and lets
	// traffic resume (the circuit is reset too).
	rec = httptest.NewRecorder()
	s.handleEmergencyStop(rec, httptest.NewRequest(http.MethodDelete, "/api/emergency-stop", nil))
	if rec.Code != http.StatusOK || guard.EmergencyLatched() || guard.CircuitTripped() {
		t.Fatalf("reset: %d latched=%v tripped=%v", rec.Code, guard.EmergencyLatched(), guard.CircuitTripped())
	}
	rec = httptest.NewRecorder()
	s.handleCircuit(rec, httptest.NewRequest(http.MethodGet, "/api/circuit", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.Latched {
		t.Fatalf("after reset: %s (%v)", rec.Body.String(), err)
	}
}
