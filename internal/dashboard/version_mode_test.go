package dashboard

// version_mode_test.go - the operating posture served by /api/version.
//
// Banking is the default posture; standalone is an explicit opt-in. The mode
// only changes what the page shows, so this test pins the wire contract, not
// any security behavior.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVersionReportsMode(t *testing.T) {
	s := NewServer()
	s.SetVersion("1.2.3")

	get := func() versionResponse {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/version", nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/version = %d", rec.Code)
		}
		var out versionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	if got := get(); got.Version != "1.2.3" || got.Mode != ModeBanking {
		t.Fatalf("default = %+v, want version 1.2.3 and mode %q", got, ModeBanking)
	}

	s.SetMode(ModeStandalone)
	if got := get(); got.Mode != ModeStandalone {
		t.Fatalf("mode = %q, want %q", got.Mode, ModeStandalone)
	}

	// Anything that is not "standalone" falls back to the banking posture.
	s.SetMode("nonsense")
	if got := get(); got.Mode != ModeBanking {
		t.Fatalf("mode = %q, want the banking default", got.Mode)
	}
	s.SetMode("  STANDALONE ")
	if got := s.Mode(); got != ModeStandalone {
		t.Fatalf("mode = %q, want %q (trimmed, case-insensitive)", got, ModeStandalone)
	}
}
