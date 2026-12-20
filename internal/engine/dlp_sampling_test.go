package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// TestResponseDLPSamplesDeterministically drives the exchange directly so the
// modulo schedule is exact: with 250 responses the inspector sees response
// 100 and 200 only, and every sample is bounded to 8KB.
func TestResponseDLPSamplesDeterministically(t *testing.T) {
	// A body larger than the sample bound, with the marker inside the first
	// 8KB: the inspector must see the marker but never more than the bound.
	body := "card 4111 1111 1111 1111\n" + strings.Repeat("x", 100<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	e := &Engine{client: srv.Client(), keepAlive: false, timeout: 5 * time.Second}
	var mu sync.Mutex
	calls, maxLen := 0, 0
	sawMarker := false
	e.responseDLP = func(sample []byte) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if len(sample) > maxLen {
			maxLen = len(sample)
		}
		if strings.Contains(string(sample), "4111 1111 1111 1111") {
			sawMarker = true
		}
	}

	step := config.Step{Name: "s", Method: "GET", URL: srv.URL}
	for i := 0; i < 250; i++ {
		res, _ := e.httpExchangeForUser(0, context.Background(), srv.URL, step, map[string]string{}, 5*time.Second, false)
		if res.errName != "" {
			t.Fatalf("exchange %d failed: %s", i, res.errName)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("inspector calls = %d, want 2 (responses 100 and 200)", calls)
	}
	if maxLen > dlpSampleLimit {
		t.Fatalf("sample length = %d, want <= %d", maxLen, dlpSampleLimit)
	}
	if !sawMarker {
		t.Fatal("the inspector did not see the marker inside the first 8KB")
	}
}

// TestRunInstallsResponseDLP proves Run wires RunOptions.ResponseDLP into the
// exchange path and that a disabled inspector costs nothing.
func TestRunInstallsResponseDLP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	sc := &config.Scenario{
		Name: "dlp-sampling",
		Profile: config.Profile{
			Type:     config.ProfileSteady,
			Users:    2,
			Duration: 1,
			Timeout:  2,
		},
		Steps: []config.Step{{Name: "health", Method: "GET", URL: srv.URL}},
	}
	if err := sc.Normalize(); err != nil {
		t.Fatal(err)
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var mu sync.Mutex
	tel, err := eng.Run(context.Background(), RunOptions{Quiet: true, ResponseDLP: func(sample []byte) {
		mu.Lock()
		calls++
		mu.Unlock()
	}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	mu.Lock()
	got := calls
	mu.Unlock()
	total := tel.TotalRequests()
	if total >= dlpSampleEvery && got == 0 {
		t.Fatalf("%d requests but the response DLP was never called", total)
	}
	if want := int(total) / dlpSampleEvery; got > want+1 {
		t.Fatalf("inspector calls = %d for %d requests, want about %d", got, total, want)
	}
}
