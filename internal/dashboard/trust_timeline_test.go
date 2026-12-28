package dashboard

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

func postJSONTrust(t *testing.T, h http.HandlerFunc, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
	return w
}

// TestTrustAPI pins a statement, follows a rotation and refuses a rollback
// through the real handlers, then proves the timeline reports each stage.
func TestTrustAPI(t *testing.T) {
	resetCertStoreForTest(t)
	s := NewServer()

	k1, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	k1h, k2h := hex.EncodeToString(k1.Public), hex.EncodeToString(k2.Public)

	s0, err := issuer.Sign(k1, issuer.Statement{Issuer: "TechCorp", Sequence: 0, Keys: []issuer.Key{{Key: k1h, Status: issuer.StatusActive}}})
	if err != nil {
		t.Fatal(err)
	}
	if w := postJSONTrust(t, s.handleTrustImport, "/api/trust/import", map[string]string{"statement": string(s0.Marshal())}); w.Code != http.StatusOK {
		t.Fatalf("import = %d: %s", w.Code, w.Body.String())
	}

	w := httptest.NewRecorder()
	s.handleTrustGet(w, httptest.NewRequest(http.MethodGet, "/api/trust", nil))
	var got struct {
		Count   int `json:"count"`
		Issuers []struct {
			Key      string `json:"key"`
			Status   string `json:"status"`
			Accepted bool   `json:"accepted"`
		} `json:"issuers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 1 || got.Issuers[0].Key != k1h || got.Issuers[0].Status != "active" || !got.Issuers[0].Accepted {
		t.Fatalf("trust list = %+v", got)
	}

	// Rotation: k1 retired, k2 active.
	time.Sleep(1100 * time.Millisecond) // certificate timestamps are second-precision
	s1, err := issuer.Sign(k1, issuer.Statement{
		Issuer: "TechCorp", Sequence: 1, PreviousHash: s0.Digest(),
		Keys: []issuer.Key{{Key: k1h, Status: issuer.StatusSuperseded}, {Key: k2h, Status: issuer.StatusActive}},
	})
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := json.Marshal([]issuer.Statement{s0, s1})
	if w := postJSONTrust(t, s.handleTrustSync, "/api/trust/sync", map[string]string{"statement": string(chain)}); w.Code != http.StatusOK {
		t.Fatalf("sync = %d: %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.handleTrustGet(w, httptest.NewRequest(http.MethodGet, "/api/trust", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 2 {
		t.Fatalf("count after rotation = %d", got.Count)
	}
	for _, e := range got.Issuers {
		if e.Key == k1h && (e.Status != "superseded" || e.Accepted) {
			t.Errorf("retired key = %+v", e)
		}
		if e.Key == k2h && (e.Status != "active" || !e.Accepted) {
			t.Errorf("active key = %+v", e)
		}
	}

	// A rollback is refused.
	if w := postJSONTrust(t, s.handleTrustSync, "/api/trust/sync", map[string]string{"statement": string(s0.Marshal())}); w.Code != http.StatusConflict {
		t.Fatalf("rollback = %d, want 409", w.Code)
	}
}

// TestTimelineStages checks the lifecycle chain for a stored certificate.
func TestTimelineStages(t *testing.T) {
	resetCertStoreForTest(t)
	s := NewServer()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c := certificate.Certificate{
		PublicKey: hex.EncodeToString(kp.Public),
		SignedAt:  time.Now().UTC().Format(time.RFC3339),
		Version:   certificate.Version,
	}
	certStoreMu.Lock()
	stored, _, err := certStoreAppendLocked(c)
	certStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.handleTimeline(w, httptest.NewRequest(http.MethodGet, "/api/timeline?id="+stored.CertificateID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("timeline = %d: %s", w.Code, w.Body.String())
	}
	var got struct {
		Stages []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"stages"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got.Stages))
	for _, st := range got.Stages {
		names = append(names, st.Name)
	}
	joined := strings.Join(names, "|")
	for _, want := range []string{"Issued", "STL anchored", "Trust verified", "Active / Revoked"} {
		if !strings.Contains(joined, want) {
			t.Errorf("timeline %q is missing %q", joined, want)
		}
	}
}
