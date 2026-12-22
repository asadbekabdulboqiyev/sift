package main

// cmd_run_pprof_test.go - --pprof serves profiles on loopback only, and only
// while the run is alive.

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestStartRunPprofServesAndStops(t *testing.T) {
	stop, url := startRunPprof("127.0.0.1:0")
	if url == "" {
		t.Fatal("pprof did not start on loopback")
	}
	resp, err := http.Get(url + "goroutine?debug=1") // #nosec G107 -- the test's own listener
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "goroutine") {
		t.Fatalf("goroutine profile: %d %.80s", resp.StatusCode, body)
	}

	// A foreign Host header is refused: DNS rebinding must not reach profiles.
	req, err := http.NewRequest(http.MethodGet, url+"goroutine?debug=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host got %d, want %d", resp.StatusCode, http.StatusForbidden)
	}

	stop()
	if resp, err := http.Get(url + "goroutine?debug=1"); err == nil { // #nosec G107 -- the test's own listener
		_ = resp.Body.Close()
		t.Fatal("the endpoint is still serving after stop")
	}
}

func TestStartRunPprofRefusesNonLoopback(t *testing.T) {
	stop, url := startRunPprof("0.0.0.0:0")
	if url != "" {
		t.Fatalf("a wildcard address was accepted: %s", url)
	}
	stop()
	stop, url = startRunPprof("")
	if url != "" {
		t.Fatalf("an empty address produced %s", url)
	}
	stop()
}
