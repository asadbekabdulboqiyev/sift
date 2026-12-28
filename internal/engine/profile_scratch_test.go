package engine

// Manual profiling harness, not part of the normal suite: run with
//   SIFT_PROFILE=1 go test ./internal/engine -run TestProfileLoopback \
//       -count=1 -cpuprofile /tmp/engine.cpu -timeout 300s
// to profile the per-request hot path against a trivial loopback server.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func TestProfileLoopback(t *testing.T) {
	if os.Getenv("SIFT_PROFILE") == "" {
		t.Skip("SIFT_PROFILE not set")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sc := &config.Scenario{
		Name:    "profile",
		BaseURL: srv.URL,
		Profile: config.Profile{Type: config.ProfileSteady, Users: 100, Duration: 5, Timeout: 5},
		Steps:   []config.Step{{Name: "r", Method: http.MethodGet, URL: "/"}},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := eng.Run(ctx, RunOptions{Out: io.Discard, Quiet: true}); err != nil {
		t.Fatal(err)
	}
}
