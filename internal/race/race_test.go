package race

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func newH2Server(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestRaceDetectsDoubleSpendWithoutMutex(t *testing.T) {
	var balance int32 = 1
	var successes int32
	srv := newH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// intentionally non-atomic TOCTOU: check then act
		b := atomic.LoadInt32(&balance)
		if b <= 0 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"ok":false,"reason":"insufficient"}`))
			return
		}
		// widen the race window
		time.Sleep(20 * time.Millisecond)
		atomic.StoreInt32(&balance, b-1)
		atomic.AddInt32(&successes, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	res, err := Run(context.Background(), Config{
		URL:     srv.URL + "/redeem",
		Method:  http.MethodPost,
		Body:    []byte(`{"coupon":"ONCE"}`),
		Streams: 20,
		Timeout: 5 * time.Second,
		Insecure: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Protocol != "h2" {
		t.Fatalf("protocol = %q, want h2", res.Protocol)
	}
	if res.Confidence != "CONFIRMED_RACE" {
		for _, r := range res.Responses {
			t.Logf("stream=%d status=%d err=%q body=%q", r.StreamID, r.StatusCode, r.Error, r.Body)
		}
		t.Fatalf("confidence = %q, want CONFIRMED_RACE (verdict=%q status=%v)", res.Confidence, res.Verdict, res.StatusCounts)
	}
	if res.SuccessCount < 2 {
		t.Fatalf("success_count = %d, want >=2 (status=%v)", res.SuccessCount, res.StatusCounts)
	}
	if atomic.LoadInt32(&successes) < 2 {
		t.Fatalf("server observed %d successes, want >=2", successes)
	}
	_ = res.MicrosecondSpread
}

func TestRaceNoFalsePositiveWithMutex(t *testing.T) {
	var balance int32 = 1
	srv := newH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// atomic/serialized: only one can win
		if atomic.CompareAndSwapInt32(&balance, 1, 0) {
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"ok":false,"reason":"already_used"}`))
	}))

	res, err := Run(context.Background(), Config{
		URL:     srv.URL + "/redeem",
		Method:  http.MethodPost,
		Body:    []byte(`{"coupon":"ONCE"}`),
		Streams: 20,
		Timeout: 5 * time.Second,
		Insecure: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.SuccessCount != 1 {
		for _, r := range res.Responses {
			t.Logf("stream=%d status=%d err=%q body=%q", r.StreamID, r.StatusCode, r.Error, r.Body)
		}
		t.Fatalf("success_count = %d, want 1 (status=%v verdict=%q)", res.SuccessCount, res.StatusCounts, res.Verdict)
	}
	if res.Confidence == "CONFIRMED_RACE" {
		t.Fatalf("unexpected CONFIRMED_RACE: %s", res.Verdict)
	}
	if res.Confidence != "SAFE_SERIALIZED" {
		t.Fatalf("confidence = %q, want SAFE_SERIALIZED (verdict=%q)", res.Confidence, res.Verdict)
	}
}
