package dashboard

// shield_status_test.go - the /api/shield/status snapshot contract.
//
// The endpoint is a read-only view over the status file `sift shield`
// publishes, so the tests cover both the live snapshot and the honest
// zeros when no gateway has ever run.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/shield"
)

func TestShieldStatusEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)

	s := NewServer()
	get := func() map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/shield/status", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/shield/status = %d", rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	// No gateway has run: zeros, explicitly not running.
	empty := get()
	if empty["running"] != false {
		t.Errorf("running = %v with no status file, want false", empty["running"])
	}
	if empty["requests_inspected"] != float64(0) || empty["threats_blocked"] != float64(0) {
		t.Errorf("counters = %v, want zeros", empty)
	}

	// A published snapshot is served field for field.
	st := shield.Status{
		Running:   true,
		Listen:    "127.0.0.1:8443",
		Upstream:  "http://127.0.0.1:8080",
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		Counters: shield.Counters{
			RequestsInspected: 42,
			ThreatsBlocked:    7,
			RaceBurstsBlocked: 3,
			ActivePolicies:    6,
		},
	}
	path := filepath.Join(home, "shield-status.json")
	if err := shield.WriteStatus(path, st); err != nil {
		t.Fatalf("write status: %v", err)
	}
	got := get()
	for k, want := range map[string]any{
		"running":             true,
		"listen":              "127.0.0.1:8443",
		"upstream":            "http://127.0.0.1:8080",
		"requests_inspected":  float64(42),
		"threats_blocked":     float64(7),
		"race_bursts_blocked": float64(3),
		"active_policies":     float64(6),
	} {
		if got[k] != want {
			t.Errorf("%s = %v, want %v", k, got[k], want)
		}
	}

	// A corrupt file must not 500 the console: it reads as "no gateway".
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if corrupt := get(); corrupt["running"] != false {
		t.Errorf("running = %v for a corrupt file, want false", corrupt["running"])
	}
}

func TestShieldStatusRejectsWrites(t *testing.T) {
	s := NewServer()
	r := httptest.NewRequest(http.MethodPost, "/api/shield/status", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/shield/status = %d, want 405", rec.Code)
	}
}
