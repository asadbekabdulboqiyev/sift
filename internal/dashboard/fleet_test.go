package dashboard

// fleet_test.go - the Bank Fleet API contract.
//
// The status endpoint is a read-only view over the registry, the shield
// snapshot and the last audit; the audit endpoint is a bounded GET per
// configured service. Both are exercised here without touching the network
// except through httptest.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fleetGET(t *testing.T, s *Server) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/fleet/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/fleet/status = %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestFleetStatusDefaults(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := NewServer()
	out := fleetGET(t, s)
	if out["count"] != float64(5) {
		t.Fatalf("count = %v, want 5", out["count"])
	}
	svcs := out["services"].([]any)
	first := svcs[0].(map[string]any)
	if first["grade"] != "-" || first["status"] != "UNCONFIGURED" {
		t.Fatalf("first service = %v", first)
	}
	if _, ok := out["audit"]; ok {
		t.Fatal("an audit is reported before one ran")
	}
}

func TestFleetAuditEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("fleet audit sent %s", r.Method)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()
	reg := `[{"id":"transfers","endpoint":"` + target.URL + `"}]`
	if err := os.WriteFile(filepath.Join(home, "fleet.json"), []byte(reg), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer()

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/fleet/audit", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/fleet/audit = %d: %s", rec.Code, rec.Body.String())
	}
	var audit map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	sum := audit["audit"].(map[string]any)
	if sum["audited"] != float64(1) || sum["skipped"] != float64(4) {
		t.Fatalf("summary = %v", sum)
	}

	// The status endpoint now carries the audit's grade.
	out := fleetGET(t, s)
	if _, ok := out["audit"]; !ok {
		t.Fatal("status does not carry the last audit")
	}
	for _, raw := range out["services"].([]any) {
		svc := raw.(map[string]any)
		if svc["id"] == "transfers" {
			if svc["grade"] != "A" || svc["dlp"] != "CLEAN" {
				t.Fatalf("transfers posture = %v", svc)
			}
		}
	}
}

func TestFleetMethodAndOriginGuards(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	s := NewServer()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/fleet/audit", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/fleet/audit = %d, want 405", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/fleet/audit", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/fleet/status", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin GET = %d, want 403", rec.Code)
	}
}

// TestFleetAuditPersistsAcrossRestart proves the audit history survives a
// dashboard restart: a fresh Server hydrates the grades from disk.
func TestFleetAuditPersistsAcrossRestart(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()
	reg := `[{"id":"transfers","endpoint":"` + target.URL + `"}]`
	if err := os.WriteFile(filepath.Join(home, "fleet.json"), []byte(reg), 0o600); err != nil {
		t.Fatal(err)
	}
	first := NewServer()
	rec := httptest.NewRecorder()
	first.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/fleet/audit", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(home, "fleet-audit.json")); err != nil {
		t.Fatalf("the audit was not persisted: %v", err)
	}

	// A brand-new server has no in-memory audit: the grade must come from the
	// persisted history.
	second := NewServer()
	out := fleetGET(t, second)
	if _, ok := out["audit"]; !ok {
		t.Fatal("a restarted dashboard lost the audit history")
	}
	for _, raw := range out["services"].([]any) {
		svc := raw.(map[string]any)
		if svc["id"] == "transfers" && svc["grade"] != "A" {
			t.Fatalf("transfers grade = %v, want A from persisted history", svc["grade"])
		}
	}
}

// TestFleetStatusLiveProbeFillsGrade proves GET /api/fleet/status itself
// probes configured endpoints, so a never-audited service still shows
// evidence-backed metrics instead of dead placeholders.
func TestFleetStatusLiveProbeFillsGrade(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()
	reg := `[{"id":"transfers","endpoint":"` + target.URL + `"}]`
	if err := os.WriteFile(filepath.Join(home, "fleet.json"), []byte(reg), 0o600); err != nil {
		t.Fatal(err)
	}
	out := fleetGET(t, NewServer())
	found := false
	for _, raw := range out["services"].([]any) {
		svc := raw.(map[string]any)
		if svc["id"] != "transfers" {
			continue
		}
		found = true
		if svc["grade"] != "A" {
			t.Fatalf("grade = %v, want A from the live probe", svc["grade"])
		}
		ev, _ := svc["evidence"].(string)
		if !strings.Contains(ev, "live probe") {
			t.Fatalf("evidence = %q, want the live probe", ev)
		}
		if svc["headers"] == nil || svc["live"] != true {
			t.Fatalf("live probe evidence missing: %v", svc)
		}
	}
	if !found {
		t.Fatal("transfers not in the matrix")
	}
}
