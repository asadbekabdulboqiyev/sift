package engine

// arrival_rate_test.go - the open-loop scheduler composes with the other
// per-request features: sampled response DLP must fire exactly as it does for
// a closed-loop steady run.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func TestArrivalRateRunSamplesResponseDLP(t *testing.T) {
	body := "card 4111 1111 1111 1111\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	sc := &config.Scenario{
		Name: "arrival-dlp",
		Profile: config.Profile{
			Type:      config.ProfileConstantRPS,
			TargetRPS: 400,
			Duration:  1,
			Timeout:   2,
		},
		Steps: []config.Step{{Name: "s", Method: http.MethodGet, URL: srv.URL}},
	}
	eng, err := New(sc)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	var sawMarker atomic.Bool
	tel, err := eng.Run(context.Background(), RunOptions{ResponseDLP: func(sample []byte) {
		calls.Add(1)
		if strings.Contains(string(sample), "4111 1111 1111 1111") {
			sawMarker.Store(true)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if tel.TotalRequests() == 0 {
		t.Fatal("the arrival-rate run executed no requests")
	}
	if calls.Load() == 0 {
		t.Fatal("sampled response DLP never fired under --arrival-rate scheduling")
	}
	if !sawMarker.Load() {
		t.Fatal("the DLP sample did not carry the response marker")
	}
}
