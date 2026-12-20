package engine

// fastclient_integration_test.go - the fast HTTP/1.1 path is actually taken
// for plaintext bodyless requests, only for those, and produces the same
// telemetry as net/http.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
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

func TestFastClientNotUsedForRequestsWithABody(t *testing.T) {
	eng, reqs, errs := runFastScenario(t, config.Step{Name: "post", Method: http.MethodPost, Body: `{"a":1}`})
	if got := eng.fastExchanges.Load(); got != 0 {
		t.Fatalf("a request with a body used the fast client %d times", got)
	}
	if reqs == 0 || errs != 0 {
		t.Fatalf("requests=%d errors=%d", reqs, errs)
	}
}
