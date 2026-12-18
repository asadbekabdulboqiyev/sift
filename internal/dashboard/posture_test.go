package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

func TestPostureStandalone(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_SIGNER", "")
	t.Setenv("SIFT_AIR_GAPPED", "")
	t.Setenv("SIFT_LDAP_URL", "")
	t.Setenv("SIFT_SAML_IDP_CERT", "")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handlePosture(rec, quorumCtxRequest(http.MethodGet, "/api/posture", nil, "bank-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("posture: %d %s", rec.Code, rec.Body.String())
	}
	var p Posture
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Posture != "STANDALONE" || p.Crypto != "Ed25519" || p.Signer != "LOCAL" || p.Workspace != "bank-a" {
		t.Fatalf("posture = %+v", p)
	}
	if p.Quorum.Configured {
		t.Fatalf("quorum reported configured without a registry: %+v", p.Quorum)
	}
}

func TestPostureEnterpriseAndAirGapped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_SIGNER", "vault://https://vault.internal")
	t.Setenv("SIFT_LDAP_URL", "ldaps://ldap.internal")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handlePosture(rec, quorumCtxRequest(http.MethodGet, "/api/posture", nil, ""))
	var p Posture
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Posture != "ENTERPRISE" || p.Signer != "VAULT" || p.Workspace != "default" {
		t.Fatalf("posture = %+v", p)
	}

	// Air-gap mode takes precedence in the posture label.
	t.Setenv("SIFT_AIR_GAPPED", "true")
	defer guard.SetEnabled(false)
	guard.SetEnabled(false)
	rec = httptest.NewRecorder()
	s.handlePosture(rec, quorumCtxRequest(http.MethodGet, "/api/posture", nil, ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Posture != "AIR-GAPPED" || !p.AirGapped {
		t.Fatalf("air-gapped posture = %+v", p)
	}
}

func TestPostureReportsQuorumRegistry(t *testing.T) {
	quorumTestServer(t)
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/posture", nil)
	req = req.WithContext(tenant.WithContext(req.Context(), "bank-a"))
	s.handlePosture(rec, req)
	var p Posture
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if !p.Quorum.Configured || p.Quorum.Threshold != 2 || p.Quorum.Officers != 2 {
		t.Fatalf("quorum posture = %+v (officers file under %s)", p.Quorum, filepath.Dir(p.Workspace))
	}
}
