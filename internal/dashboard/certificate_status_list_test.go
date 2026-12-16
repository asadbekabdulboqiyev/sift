package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
)

// TestCertificateStatusListEndpoint pins the offline status list: one signed
// snapshot that names every locally revoked id, verifiable against the
// dashboard's own sealing key.
func TestCertificateStatusListEndpoint(t *testing.T) {
	home := resetCertStoreForTest(t)
	_ = resetRevokedStoreForTest(t)
	t.Setenv("SIFT_HOME", home)

	if _, err := certStoreRevoke("ss-cert-jury-1", "jury test"); err != nil {
		t.Fatalf("certStoreRevoke: %v", err)
	}

	s := NewServer()
	w := httptest.NewRecorder()
	s.handleCertificateStatusList(w, httptest.NewRequest(http.MethodGet, "/api/certificate/status-list", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status-list = %d: %s", w.Code, w.Body.String())
	}
	var list revocation.StatusList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := list.VerifySignature(); err != nil {
		t.Fatalf("the served list does not verify: %v", err)
	}
	if !list.IsRevoked("ss-cert-jury-1") {
		t.Fatalf("revoked id missing from the list: %v", list.Revoked)
	}
	if _, err := list.IssuedAtTime(); err != nil {
		t.Fatalf("issued_at: %v", err)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	w = httptest.NewRecorder()
	s.handleCertificateStatusList(w, httptest.NewRequest(http.MethodPost, "/api/certificate/status-list", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status-list = %d, want 405", w.Code)
	}
}
