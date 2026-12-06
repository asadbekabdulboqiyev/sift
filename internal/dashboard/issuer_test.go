package dashboard

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

// resetIssuerForTest gives the test its own home and clears the published chain.
func resetIssuerForTest(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	return home
}

func TestIssuerAPI(t *testing.T) {
	resetIssuerForTest(t)
	s := NewServer()

	// Nothing published yet.
	w := httptest.NewRecorder()
	s.handleIssuerGet(w, httptest.NewRequest(http.MethodGet, "/api/issuer", nil))
	var sum map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum["published"] != false {
		t.Fatalf("summary = %v", sum)
	}

	// Publish the dashboard's own key.
	w = httptest.NewRecorder()
	s.handleIssuerPublishOwn(w, httptest.NewRequest(http.MethodPost, "/api/issuer/publish-own", strings.NewReader(`{"label":"Dash"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("publish-own = %d: %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	s.handleIssuerGet(w, httptest.NewRequest(http.MethodGet, "/api/issuer", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum["published"] != true || sum["sequence"].(float64) != 0 {
		t.Fatalf("summary = %v", sum)
	}

	// Rotating swaps the key file and extends the chain.
	oldKP, err := attest.LoadKeypairPEM(dashboardCertificateKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	s.handleIssuerRotate(w, httptest.NewRequest(http.MethodPost, "/api/issuer/rotate", strings.NewReader(`{"reason":"test"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("rotate = %d: %s", w.Code, w.Body.String())
	}
	newKP, err := attest.LoadKeypairPEM(dashboardCertificateKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKP.Public, newKP.Public) {
		t.Fatal("rotation did not change the key")
	}
	chain, err := loadIssuerChain()
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.VerifyChain(chain); err != nil {
		t.Fatalf("rotated chain does not verify: %v", err)
	}
	last := chain[len(chain)-1]
	if last.Sequence != 1 {
		t.Fatalf("sequence = %d", last.Sequence)
	}
	if st, _ := last.Status(hex.EncodeToString(oldKP.Public)); st.Status != issuer.StatusSuperseded {
		t.Errorf("old key status = %q", st.Status)
	}
	if st, _ := last.Status(hex.EncodeToString(newKP.Public)); st.Status != issuer.StatusActive {
		t.Errorf("new key status = %q", st.Status)
	}
	// The old key is archived so old certificates can still be revoked.
	if _, err := os.Stat(filepath.Join(homeDir(t), "certificate-key.pem."+hex.EncodeToString(oldKP.Public)[:16]+".pem")); err != nil {
		t.Errorf("archived key missing: %v", err)
	}

	// A statement from another issuer cannot be injected.
	other, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	forged, err := issuer.Sign(other, issuer.Statement{
		Issuer: "Evil", Sequence: 2, PreviousHash: last.Digest(),
		Keys: []issuer.Key{{Key: hex.EncodeToString(other.Public), Status: issuer.StatusActive}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(forged)
	w = httptest.NewRecorder()
	s.handleIssuerPublish(w, httptest.NewRequest(http.MethodPost, "/api/issuer/publish", bytes.NewReader(body)))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("forged publish = %d, want 422 (%s)", w.Code, w.Body.String())
	}
}

func homeDir(t *testing.T) string {
	t.Helper()
	return os.Getenv("SIFT_HOME")
}
