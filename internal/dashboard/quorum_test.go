package dashboard

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/tenant"
)

// quorumTestServer points the quorum paths at a temp home with two officers.
func quorumTestServer(t *testing.T) (a, b *attest.Keypair) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_QUORUM_DIR", filepath.Join(home, "quorum"))
	t.Setenv("SIFT_QUORUM_OFFICERS", filepath.Join(home, "officers.json"))

	a, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, err = attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := quorum.OfficersConfig{
		Threshold: 2,
		Officers: []quorum.Officer{
			{ID: "alice", PublicKey: hex.EncodeToString(a.Public)},
			{ID: "bob", PublicKey: hex.EncodeToString(b.Public)},
		},
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(home, "officers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return a, b
}

func quorumCtxRequest(method, target string, body []byte, tenantID string) *http.Request {
	var r *http.Request
	if body == nil {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, bytes.NewReader(body))
	}
	if tenantID != "" {
		r = r.WithContext(tenant.WithContext(r.Context(), tenantID))
	}
	return r
}

func TestQuorumDashboardFlow(t *testing.T) {
	alice, bob := quorumTestServer(t)
	s := &Server{}

	// Open a 2-of-2 request for a production pentest.
	body, _ := json.Marshal(quorumRequestAPI{Action: quorum.ActionProductionPentest, Resource: "https://api.example.com", RequestedBy: "ciso"})
	rec := httptest.NewRecorder()
	s.handleQuorumRequest(rec, quorumCtxRequest(http.MethodPost, "/api/quorum/request", body, "bank-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("request: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Request quorum.Request `json:"request"`
		Digest  string         `json:"digest"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(created.Digest)
	if err != nil || len(digest) == 0 {
		t.Fatalf("digest %q: %v", created.Digest, err)
	}
	id := created.Request.ID

	// A wrong signature is refused.
	bad := ed25519.Sign(alice.Private, []byte("not the digest"))
	approveBody, _ := json.Marshal(quorumApproveAPI{ID: id, Officer: "alice", Signature: hex.EncodeToString(bad)})
	rec = httptest.NewRecorder()
	s.handleQuorumApprove(rec, quorumCtxRequest(http.MethodPost, "/api/quorum/approve", approveBody, "bank-a"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad signature: %d %s", rec.Code, rec.Body.String())
	}

	// Both officers sign the digest.
	for _, o := range []struct {
		id string
		kp *attest.Keypair
	}{{"alice", alice}, {"bob", bob}} {
		sig := ed25519.Sign(o.kp.Private, digest)
		b, _ := json.Marshal(quorumApproveAPI{ID: id, Officer: o.id, Signature: hex.EncodeToString(sig)})
		rec = httptest.NewRecorder()
		s.handleQuorumApprove(rec, quorumCtxRequest(http.MethodPost, "/api/quorum/approve", b, "bank-a"))
		if rec.Code != http.StatusOK {
			t.Fatalf("approve %s: %d %s", o.id, rec.Code, rec.Body.String())
		}
	}

	// Status shows the approved request.
	rec = httptest.NewRecorder()
	s.handleQuorumStatus(rec, quorumCtxRequest(http.MethodGet, "/api/quorum/status?id="+id, nil, "bank-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	var status struct {
		Request quorum.Request `json:"request"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	if status.Request.State != quorum.StateApproved || len(status.Request.Approvals) != 2 {
		t.Fatalf("status = %q with %d approvals", status.Request.State, len(status.Request.Approvals))
	}

	// Another workspace cannot see it.
	rec = httptest.NewRecorder()
	s.handleQuorumStatus(rec, quorumCtxRequest(http.MethodGet, "/api/quorum/status?id="+id, nil, "bank-b"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant status: %d %s", rec.Code, rec.Body.String())
	}

	// The list is tenant-scoped.
	rec = httptest.NewRecorder()
	s.handleQuorumList(rec, quorumCtxRequest(http.MethodGet, "/api/quorum/list", nil, "bank-a"))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(id)) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.handleQuorumList(rec, quorumCtxRequest(http.MethodGet, "/api/quorum/list", nil, "bank-b"))
	if rec.Code != http.StatusOK || bytes.Contains(rec.Body.Bytes(), []byte(id)) {
		t.Fatalf("cross-tenant list: %d %s", rec.Code, rec.Body.String())
	}
}

func TestQuorumDashboardNotConfigured(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	t.Setenv("SIFT_QUORUM_DIR", filepath.Join(home, "quorum"))
	t.Setenv("SIFT_QUORUM_OFFICERS", filepath.Join(home, "missing.json"))
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleQuorumList(rec, quorumCtxRequest(http.MethodGet, "/api/quorum/list", nil, "bank-a"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("not configured: %d %s", rec.Code, rec.Body.String())
	}
}
