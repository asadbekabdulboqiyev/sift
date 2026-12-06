package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/audit360"
)

func TestAudit360StartMethodAndOriginGuards(t *testing.T) {
	s := NewServer()

	req := httptest.NewRequest(http.MethodGet, "/api/audit-360", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/audit-360 status = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}

	// Cross-origin POST must be rejected before body/validation processing.
	req = httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Host", "127.0.0.1:8888")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestAudit360StartRejectsInvalidAndUnauthorizedRequests(t *testing.T) {
	s := NewServer()

	// Invalid JSON
	req := httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON status = %d, want %d (body=%s)", w.Code, http.StatusBadRequest, w.Body.String())
	}

	// Missing target_url -> validation error (bad request)
	req = httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{"mode":"passive"}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing target status = %d, want %d (body=%s)", w.Code, http.StatusBadRequest, w.Body.String())
	}

	// Invalid mode -> validation error.
	req = httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{"target_url":"http://127.0.0.1:8090","mode":"weird"}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode status = %d, want %d (body=%s)", w.Code, http.StatusBadRequest, w.Body.String())
	}

	// Overlong target_url -> validation error (400, not 403).
	long := "https://example.com/" + strings.Repeat("a", 2100)
	req = httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{"target_url":"`+long+`","mode":"passive"}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("overlong target status = %d, want %d (body=%s)", w.Code, http.StatusBadRequest, w.Body.String())
	}

	// Standard mode requires explicit authorization confirmation.
	req = httptest.NewRequest(http.MethodPost, "/api/audit-360", strings.NewReader(`{"target_url":"http://127.0.0.1:8090","mode":"standard","authorized":false}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("standard without authorization status = %d, want %d (body=%s)", w.Code, http.StatusForbidden, w.Body.String())
	}
}

func TestAudit360StatusGuardsAndNotFound(t *testing.T) {
	s := NewServer()

	req := httptest.NewRequest(http.MethodPost, "/api/audit-360/status?job_id=x", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status endpoint = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/status", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing job_id status = %d, want %d", w.Code, http.StatusBadRequest)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/status?job_id=missing", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown job status = %d, want %d", w.Code, http.StatusNotFound)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if ok, _ := payload["ok"].(bool); ok {
		t.Fatalf("unknown job ok=true, want false")
	}
}

func TestAudit360StreamGuards(t *testing.T) {
	s := NewServer()

	req := httptest.NewRequest(http.MethodPost, "/api/audit-360/stream?job_id=x", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST stream = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/stream", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing job_id stream = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestAudit360DownloadGuards(t *testing.T) {
	s := NewServer()

	req := httptest.NewRequest(http.MethodPost, "/api/audit-360/download?job_id=x&format=json", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST download = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}

	// Cross-origin GET must be rejected.
	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/download?job_id=x&format=json", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Host", "127.0.0.1:8888")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin download = %d, want %d", w.Code, http.StatusForbidden)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/download?format=json", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing job_id download = %d, want %d", w.Code, http.StatusBadRequest)
	}

	// Unsupported format is rejected before job lookup.
	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/download?job_id=missing&format=xml", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unsupported format download = %d, want %d", w.Code, http.StatusBadRequest)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audit-360/download?job_id=missing&format=json", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing job download = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestAudit360Helpers(t *testing.T) {
	s := NewServer()
	if got := s.demoStoreTargetURL(); got == "" {
		t.Fatal("demoStoreTargetURL returned empty string")
	}

	s.SetVersion("1.2.3")
	if got := s.versionOrDefault(); got != "1.2.3" {
		t.Fatalf("versionOrDefault() = %q, want 1.2.3", got)
	}

	if got := sanitizeAudit360DownloadID(""); got != "report" {
		t.Fatalf("sanitizeAudit360DownloadID(empty) = %q, want report", got)
	}
	if got := sanitizeAudit360DownloadID("sift360/abc:def"); got != "sift360_abc_def" {
		t.Fatalf("sanitizeAudit360DownloadID = %q, want sift360_abc_def", got)
	}
}

// TestAudit360SigningKeyPathUsesSiftHome pins the identity location: the 360°
// signing key lives beside the certificate key, so one backup covers every
// identity the install issues with, and an isolated SIFT_HOME keeps a test run
// out of the real keyring.
func TestAudit360SigningKeyPathUsesSiftHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)

	want := filepath.Join(home, "audit360-key.pem")
	if got := audit360SigningKeyPath(); got != want {
		t.Fatalf("audit360SigningKeyPath() = %q, want %q", got, want)
	}
}

// TestAudit360VerifyTransparency proves the web verifier checks the inclusion
// proof, not just the seal: with transparency required, an unanchored report is
// invalid even though its signature is good, and anchoring the seal payload
// flips it to valid.
func TestAudit360VerifyTransparency(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	s := NewServer()
	s.SetTranslogDir(filepath.Join(home, "translog"))

	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	rep := &audit360.Audit360Report{
		TargetURL:       "https://example.test/app",
		Timestamp:       "2026-01-02T03:04:05Z",
		RiskLevel:       "low",
		ResilienceScore: 82,
	}
	if _, _, _, err := audit360.SealWithKey(rep, kp); err != nil {
		t.Fatalf("SealWithKey: %v", err)
	}
	body, err := json.Marshal(map[string]any{"report": rep})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	verify := func() map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/audit-360/verify", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handleAudit360Verify(w, req)
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, w.Body.String())
		}
		return resp
	}

	t.Setenv("SIFT_TRANSPARENCY_REQUIRE", "true")
	resp := verify()
	if resp["valid"] != false {
		t.Fatalf("required policy accepted an unanchored report: %v", resp)
	}
	if reason, _ := resp["error"].(string); !strings.Contains(reason, "not anchored") {
		t.Errorf("error = %q", reason)
	}

	payload, err := audit360.SealPayload(rep)
	if err != nil {
		t.Fatalf("SealPayload: %v", err)
	}
	tr := s.transparencyConfig()
	tr.Enabled = true
	if _, _, _, err := tr.Anchor("audit360", rep.CertificateID, payload); err != nil {
		t.Fatalf("anchor: %v", err)
	}

	resp = verify()
	if resp["valid"] != true {
		t.Fatalf("anchored report rejected: %v", resp)
	}
	trm, _ := resp["transparency"].(map[string]any)
	if trm == nil || trm["verified"] != true || trm["anchored"] != true {
		t.Fatalf("transparency = %v", trm)
	}
}
