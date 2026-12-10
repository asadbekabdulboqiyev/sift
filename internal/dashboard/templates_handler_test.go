package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func templatesPost(t *testing.T, s *Server, target, ticket, tmplYAML string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"target": target, "authorized": ticket, "template": tmplYAML,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/templates/run", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleTemplatesRun(rec, req)
	return rec
}

const testLoginTemplate = `
id: test-login-page
info:
  name: Login page present
  severity: medium
requests:
  - path: /admin
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["Login"]
`

func TestTemplatesRunAuthorizedFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Login</title>")
	}))
	defer srv.Close()

	s := owaspTestServer(t)
	writeDashboardPolicy(t, "127.0.0.1", "PT-1")

	rec := templatesPost(t, s, srv.URL, "PT-1", testLoginTemplate)
	if rec.Code != http.StatusOK {
		t.Fatalf("templates run = %d, want 200\nbody: %s", rec.Code, rec.Body.String())
	}
	var res TemplatesRunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Found != 1 || res.Template != "test-login-page" {
		t.Fatalf("result = %+v, want ok/found=1/template id", res)
	}
	if len(res.Findings) == 0 || res.Findings[0].Title != "Login page present" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestTemplatesRunRequiresTicket(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Login</title>")
	}))
	defer srv.Close()

	s := owaspTestServer(t)
	writeDashboardPolicy(t, "127.0.0.1", "PT-1")

	rec := templatesPost(t, s, srv.URL, "", testLoginTemplate)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no-ticket run = %d, want 403\nbody: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "denied") {
		t.Fatalf("body = %s, want denied reason", rec.Body.String())
	}
}

func TestTemplatesRunBadTemplateRejected(t *testing.T) {
	s := owaspTestServer(t)
	writeDashboardPolicy(t, "127.0.0.1", "PT-1")

	rec := templatesPost(t, s, "http://127.0.0.1:9", "PT-1", "id: [broken")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad template = %d, want 400\nbody: %s", rec.Code, rec.Body.String())
	}
}

// TestTemplatesRunResultIsACertificateReport pins the round trip the UI relies
// on: the run response is itself a templates report the certificate endpoint
// accepts, with every evidence field preserved.
func TestTemplatesRunResultIsACertificateReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>Login</title>")
	}))
	defer srv.Close()

	s := owaspTestServer(t)
	writeDashboardPolicy(t, "127.0.0.1", "PT-1")

	rec := templatesPost(t, s, srv.URL, "PT-1", testLoginTemplate)
	if rec.Code != http.StatusOK {
		t.Fatalf("templates run = %d, want 200\nbody: %s", rec.Code, rec.Body.String())
	}
	var res TemplatesRunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Templates != 1 {
		t.Errorf("Templates = %d, want 1", res.Templates)
	}
	if res.StartedAt.IsZero() {
		t.Error("StartedAt is zero; the certificate parser rejects it")
	}
	if res.Duration <= 0 {
		t.Errorf("Duration = %v, want > 0", res.Duration)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.IsTemplatesReport(raw) {
		t.Fatal("the run response is not recognised as a templates report")
	}
	tr, err := certificate.ParseTemplatesReport(raw)
	if err != nil {
		t.Fatalf("ParseTemplatesReport: %v", err)
	}
	if len(tr.Findings) != 1 || tr.Findings[0].ID == "" || tr.Findings[0].PoC == "" {
		t.Fatalf("findings lost evidence fields in the round trip: %+v", tr.Findings)
	}
}

// TestPositiveDuration pins the evidence rule: a measured zero (a run inside
// one clock tick on a coarse Windows clock) becomes the smallest positive
// bound, because the certificate parsers reject zero as unpopulated.
func TestPositiveDuration(t *testing.T) {
	cases := []struct{ in, want time.Duration }{
		{0, time.Nanosecond},
		{-time.Second, time.Nanosecond},
		{time.Microsecond, time.Microsecond},
		{2 * time.Millisecond, 2 * time.Millisecond},
	}
	for _, tc := range cases {
		if got := positiveDuration(tc.in); got != tc.want {
			t.Errorf("positiveDuration(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
