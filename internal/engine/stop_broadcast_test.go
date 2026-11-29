package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// TestStopOnStatusCancelsInFlightIterations is the S-04 regression: the global
// stop flag used to be checked only at the beginning of an iteration, so a
// worker already parked in think_time sent its next request ~311 ms after
// another worker had hit 429 and halted the run.
//
// Both /rl requests are released together: one returns 429 (arming the global
// stop flag), the other returns 200 and then sleeps in think_time. No /after
// request may be issued once the stop has fired.
func TestStopOnStatusCancelsInFlightIterations(t *testing.T) {
	var rlArrived atomic.Int32
	var afterHits atomic.Int64
	releaseRL := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRL) }) }
	defer release()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rl":
			if rlArrived.Add(1) == 1 {
				// Unblocked by the test once both workers are in flight.
				<-releaseRL
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			<-releaseRL
			w.WriteHeader(http.StatusOK)
		case "/after":
			afterHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sc := flowScenario([]config.Step{
		{
			Name: "rl", Method: http.MethodGet, URL: srv.URL + "/rl",
			StopOnStatus: "429",
			ThinkTime:    0.311, // the exact delay from the confirmed repro
		},
		{
			Name: "after", Method: http.MethodGet, URL: srv.URL + "/after",
		},
	}, config.Profile{Users: 2, Duration: 2, Timeout: 5})
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the concrete flag: Run deletes its registry entry on return, and a
	// later stopFlag() call would create a fresh, unarmed one.
	flag := eng.stopFlag()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := eng.Run(ctx, RunOptions{Out: io.Discard, Quiet: true})
		done <- err
	}()

	deadline := time.Now().Add(3 * time.Second)
	for rlArrived.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := rlArrived.Load(); got < 2 {
		release()
		t.Fatalf("/rl arrivals = %d, want 2 (both workers must be in flight)", got)
	}
	release()

	// The stop flag is marked when the 429 iteration finishes. At this point
	// the second worker is still inside think_time in the buggy build.
	deadline = time.Now().Add(3 * time.Second)
	for !flag.armed() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !flag.armed() {
		t.Fatal("stop_on_status did not arm the global stop flag")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Run did not return after the global stop")
	}

	if got := afterHits.Load(); got != 0 {
		t.Errorf("/after hits = %d, want 0: in-flight iterations must not send new requests after stop", got)
	}
}
