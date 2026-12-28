package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func raceEngine(t *testing.T, url string) (*Engine, config.Step) {
	t.Helper()
	step := config.Step{Name: "burst", Type: "race_burst", URL: url, Body: `{"amount":10}`, RaceConcurrency: 6}
	sc := &config.Scenario{
		Name:    "race",
		Profile: config.Profile{Type: config.ProfileSteady, Users: 1, Duration: 1, Timeout: 5},
		Steps:   []config.Step{step},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	return eng, step
}

// TestRaceBurstStepDetectsDoubleSpend proves the YAML step really runs the
// race engine: a transfer endpoint that accepts the same idempotency key
// several times with distinct transaction ids is a confirmed double-spend and
// fails the step (so the SLA gate sees it).
func TestRaceBurstStepDetectsDoubleSpend(t *testing.T) {
	var txn atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := txn.Add(1)
		fmt.Fprintf(w, `{"success":true,"balance":%d,"transaction_id":"txn-%d"}`, 1000-n*10, n)
	}))
	defer srv.Close()

	eng, step := raceEngine(t, srv.URL)
	res := eng.runStepForUser(context.Background(), step, map[string]string{}, 0)
	if res.errName != "race_confirmed" {
		t.Fatalf("errName = %q, want race_confirmed (status %d)", res.errName, res.status)
	}
	if res.status != http.StatusOK {
		t.Fatalf("status = %d, want the real 200", res.status)
	}
}

// TestRaceBurstStepCorrectServer is the no-false-positive case: the same key
// returns the same transaction.
func TestRaceBurstStepCorrectServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true,"balance":900,"transaction_id":"txn-fixed"}`)
	}))
	defer srv.Close()

	eng, step := raceEngine(t, srv.URL)
	res := eng.runStepForUser(context.Background(), step, map[string]string{}, 0)
	if res.errName != "" {
		t.Fatalf("correct server flagged: %q", res.errName)
	}
	if res.latency <= 0 || res.latency > 10*time.Second {
		t.Fatalf("latency = %s", res.latency)
	}
}

// TestRaceBurstResolvesBaseURL: a race_burst step with a relative URL must
// dial base_url + path like an http step. Before the fix it dialed "" and every
// attempt failed with "unsupported protocol scheme" while the step reported
// success.
func TestRaceBurstResolvesBaseURL(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hits.Add(1)
		}
		fmt.Fprint(w, `{"success":true,"balance":900,"transaction_id":"txn-fixed"}`)
	}))
	defer srv.Close()

	step := config.Step{Name: "burst", Type: "race_burst", URL: "/transfer", Method: "POST", RaceConcurrency: 3, RaceIdempotencyKey: "k"}
	sc := &config.Scenario{
		Name:    "race",
		BaseURL: srv.URL,
		Profile: config.Profile{Type: config.ProfileSteady, Users: 1, Duration: 1, Timeout: 5},
		Steps:   []config.Step{step},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	res := eng.runStepForUser(context.Background(), sc.Steps[0], map[string]string{}, 0)
	if res.errName != "" {
		t.Fatalf("errName = %q, want a clean burst (status %d)", res.errName, res.status)
	}
	if res.status != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.status)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("server hits = %d, want 3", got)
	}
}

// TestRaceBurstStepCanceledContextNoPanic: the circuit breaker cancels the
// run mid-burst, so Run can return no report at all. The step must classify it
// as canceled instead of dereferencing the nil report.
func TestRaceBurstStepCanceledContextNoPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"success":true,"balance":900,"transaction_id":"txn-fixed"}`)
	}))
	defer srv.Close()

	eng, step := raceEngine(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, _ := eng.raceBurstStep(ctx, step.URL, step, map[string]string{}, 5*time.Second)
	if res.errName != "canceled" {
		t.Fatalf("errName = %q, want canceled", res.errName)
	}
}
