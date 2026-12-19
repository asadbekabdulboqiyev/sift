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
