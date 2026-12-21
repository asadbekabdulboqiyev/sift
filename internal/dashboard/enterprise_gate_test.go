package dashboard

// enterprise_gate_test.go - the license gate injected for Enterprise routes.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func gateCall(s *Server, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestEnterpriseGateLocksTaggedRoutes(t *testing.T) {
	s := NewServer()
	asked := map[string]string{} // path -> feature the gate received
	s.SetEnterpriseGate(func(feature string) error {
		return errors.New("no Enterprise license is active for " + feature)
	})

	for path, want := range map[string]string{
		"/api/quorum/list":   "quorum",
		"/api/translog/sth":  "translog",
		"/api/shield/status": "shield",
	} {
		rec := gateCall(s, path)
		asked[path] = want
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403", path, rec.Code)
		}
		var body struct {
			Code    string `json:"code"`
			Feature string `json:"feature"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s json: %v (%s)", path, err, rec.Body)
		}
		if body.Code != "license_required" || body.Feature != want || body.Error == "" {
			t.Fatalf("%s unexpected body: %+v", path, body)
		}
	}
	if len(asked) != 3 {
		t.Fatalf("expected three gated families, got %v", asked)
	}

	// A core route is never gated.
	if rec := gateCall(s, "/api/version"); rec.Code != http.StatusOK {
		t.Fatalf("/api/version = %d (%s), want 200", rec.Code, rec.Body)
	}
}

func TestEnterpriseGateAllowsUnlockedFeature(t *testing.T) {
	s := NewServer()
	s.SetEnterpriseGate(func(string) error { return nil })
	rec := gateCall(s, "/api/quorum/list")
	if strings.Contains(rec.Body.String(), "license_required") {
		t.Fatalf("the handler did not run: %s", rec.Body)
	}
}

func TestEnterpriseGateNilKeepsRoutesOpen(t *testing.T) {
	s := NewServer()
	// No gate installed: the historical behavior, the handler runs.
	if rec := gateCall(s, "/api/quorum/list"); strings.Contains(rec.Body.String(), "license_required") {
		t.Fatalf("a nil gate must not lock anything: %s", rec.Body)
	}
}
