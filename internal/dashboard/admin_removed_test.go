package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminBypassRoutesRemoved(t *testing.T) {
	s := NewServer()
	for _, path := range []string{"/api/admin", "/api/admin/unlock", "/api/admin/lock", "/api/admin/status"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s: expected 404, got %d body=%s", path, w.Code, w.Body.String())
		}
	}
}

func TestExternalActiveRunBlockedWithoutDomainProof_Dashboard(t *testing.T) {
	s := NewServer()
	body := `{"target_url":"https://93.184.216.34","users":1,"duration_seconds":1}`
	req := httptest.NewRequest(http.MethodPost, "/api/run/start", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(strings.ToLower(w.Body.String()), "domain ownership proof") {
		t.Fatalf("expected domain proof denial, body=%s", w.Body.String())
	}
}

func TestLocalhostRunAllowedWithoutTicket_Dashboard(t *testing.T) {
	s := NewServer()
	// no command handler => 503 means gate passed but no engine wired; that's fine (not 403)
	body := `{"target_url":"http://127.0.0.1:8080","users":1,"duration_seconds":1}`
	req := httptest.NewRequest(http.MethodPost, "/api/run/start", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code == http.StatusForbidden {
		t.Fatalf("localhost should be free, got 403 body=%s", w.Body.String())
	}
}
