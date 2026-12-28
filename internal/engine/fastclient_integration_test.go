package engine

// fastclient_integration_test.go - the fast HTTP/1.1 path is actually taken
// for plaintext bodyless requests, only for those, and produces the same
// telemetry as net/http.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/fastclient"
)

func runFastScenario(t *testing.T, step config.Step) (*Engine, uint64, uint64) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
	}))
	t.Cleanup(srv.Close)
	step.URL = srv.URL
	sc := &config.Scenario{
		Name:    "fast",
		Profile: config.Profile{Type: config.ProfileSteady, Users: 4, Duration: 1, Timeout: 5},
		Steps:   []config.Step{step},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	tel, err := eng.Run(context.Background(), RunOptions{Quiet: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return eng, tel.TotalRequests(), tel.TotalErrors()
}

func TestFastClientServesPlainHTTPGet(t *testing.T) {
	eng, reqs, errs := runFastScenario(t, config.Step{Name: "get", Method: http.MethodGet})
	if got := eng.fastExchanges.Load(); got == 0 {
		t.Fatal("a plaintext GET did not use the fast client")
	}
	if reqs == 0 || errs != 0 {
		t.Fatalf("requests=%d errors=%d, want requests>0 and 0 errors", reqs, errs)
	}
}

func TestFastClientServesRequestsWithABody(t *testing.T) {
	eng, reqs, errs := runFastScenario(t, config.Step{Name: "post", Method: http.MethodPost, Body: `{"a":1}`})
	if got := eng.fastExchanges.Load(); got == 0 {
		t.Fatal("a plaintext POST did not use the fast client")
	}
	if reqs == 0 || errs != 0 {
		t.Fatalf("requests=%d errors=%d", reqs, errs)
	}
}

// TestFastEligibleRejectsUserinfo: a URL with credentials would need the
// Basic auth header net/http adds; the fast path refuses it instead of
// sending the request unauthenticated.
func TestFastEligibleRejectsUserinfo(t *testing.T) {
	e := &Engine{fast: &fastclient.Transport{}}
	u, err := url.Parse("http://user:pass@127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	if e.fastEligible(&http.Request{Method: http.MethodGet, URL: u}) {
		t.Fatal("a URL with userinfo was routed to the fast path")
	}
	plain, _ := url.Parse("http://127.0.0.1:1/")
	if !e.fastEligible(&http.Request{Method: http.MethodGet, URL: plain}) {
		t.Fatal("a plain http GET was not routed to the fast path")
	}
}

// TestFastClientServesHTTPSGet: https joins the fast path when the engine's
// own TLS policy can be reused (no fingerprint). The test target is a
// self-signed httptest server, so the scenario opts into skip-verify.
func TestFastClientServesHTTPSGet(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	sc := &config.Scenario{
		Name: "fast-tls",
		Profile: config.Profile{
			Type: config.ProfileSteady, Users: 4, Duration: 1, Timeout: 5,
			InsecureSkipVerify: true,
		},
		Steps: []config.Step{{Name: "get", Method: http.MethodGet, URL: srv.URL}},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()
	tel, err := eng.Run(context.Background(), RunOptions{Quiet: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if eng.fastExchanges.Load() == 0 {
		t.Fatal("an https GET did not use the fast client")
	}
	if tel.TotalRequests() == 0 || tel.TotalErrors() != 0 {
		t.Fatalf("requests=%d errors=%d", tel.TotalRequests(), tel.TotalErrors())
	}
}
