package racespend

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type bankState struct {
	mu      sync.Mutex
	balance int64
	txns    map[string]int64
	nextID  int64
}

func newRacyBank(initial int64) *httptest.Server {
	// Intentionally racy: read-check-write without lock and with a small
	// sleep to widen the race window. This simulates a vulnerable
	// transfer endpoint.
	var balance atomic.Int64
	balance.Store(initial)
	var nextID atomic.Int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Amount int64 `json:"amount"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Amount <= 0 {
			req.Amount = 10
		}
		// RACE: read
		cur := balance.Load()
		// widen window
		time.Sleep(2 * time.Millisecond)
		if cur < req.Amount {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "insufficient_funds", "balance": cur})
			return
		}
		// RACE: write without atomic compare/exchange
		balance.Store(cur - req.Amount)
		id := nextID.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"transaction_id": id,
			"balance":        cur - req.Amount,
			"amount":         req.Amount,
		})
	}))
}

func newSafeBank(initial int64) *httptest.Server {
	st := &bankState{balance: initial, txns: map[string]int64{}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Amount int64 `json:"amount"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Amount <= 0 {
			req.Amount = 10
		}
		key := r.Header.Get("Idempotency-Key")
		st.mu.Lock()
		defer st.mu.Unlock()
		if key != "" {
			if txnID, ok := st.txns[key]; ok {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":             true,
					"transaction_id": txnID,
					"balance":        st.balance,
					"amount":         req.Amount,
					"idempotent":     true,
				})
				return
			}
		}
		if st.balance < req.Amount {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "insufficient_funds", "balance": st.balance})
			return
		}
		st.balance -= req.Amount
		st.nextID++
		txnID := st.nextID
		if key != "" {
			st.txns[key] = txnID
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"transaction_id": txnID,
			"balance":        st.balance,
			"amount":         req.Amount,
		})
	}))
}

func newNoIdempotencyBank(initial int64) *httptest.Server {
	// Correctly serialized balance but ignores idempotency keys, so the
	// same logical transfer can be committed multiple times.
	st := &bankState{balance: initial, txns: map[string]int64{}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Amount int64 `json:"amount"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Amount <= 0 {
			req.Amount = 10
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.balance < req.Amount {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "insufficient_funds", "balance": st.balance})
			return
		}
		st.balance -= req.Amount
		st.nextID++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"transaction_id": st.nextID,
			"balance":        st.balance,
			"amount":         req.Amount,
		})
	}))
}

func TestRunRacyBankDetected(t *testing.T) {
	srv := newRacyBank(10) // only enough for 1 debit of 10
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		Concurrency:       8,
		Timeout:           2 * time.Second,
		IdempotencyHeader: "Idempotency-Key",
		IdempotencyKey:    "same-key-1",
	}, Request{
		Method: http.MethodPost,
		URL:    srv.URL + "/transfer",
		Headers: map[string]string{
			"Authorization": "Bearer supersecret",
		},
		Body: []byte(`{"amount":10}`),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report == nil {
		t.Fatal("nil report")
	}
	if len(report.Attempts) != 8 {
		t.Fatalf("attempts=%d want 8", len(report.Attempts))
	}
	if report.Successes <= 1 {
		t.Fatalf("expected multiple successes from racy bank, got %d", report.Successes)
	}
	if !report.DoubleSpend {
		t.Fatalf("expected DoubleSpend=true, findings=%+v", report.Findings)
	}
	if !report.IdempotencyMissing {
		t.Fatalf("expected IdempotencyMissing=true, findings=%+v", report.Findings)
	}
	if !report.Overdraft {
		// racy bank may report negative/invalid balances; overdraft should be detected
		// when balance goes below zero OR debit count exceeds inferred start.
		t.Fatalf("expected Overdraft=true, findings=%+v", report.Findings)
	}
	if !hasFindingKind(report.Findings, "double_spend") {
		t.Fatalf("missing double_spend finding: %+v", report.Findings)
	}
	// Sanitization: no raw auth token in report.
	for _, a := range report.Attempts {
		if strings.Contains(a.Body, "supersecret") {
			t.Fatalf("attempt body leaked secret: %q", a.Body)
		}
	}
}

func TestRunSafeBankNoFalsePositive(t *testing.T) {
	srv := newSafeBank(10)
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		Concurrency:       8,
		Timeout:           2 * time.Second,
		IdempotencyHeader: "Idempotency-Key",
		IdempotencyKey:    "same-key-safe",
	}, Request{
		Method:  http.MethodPost,
		URL:     srv.URL + "/transfer",
		Headers: map[string]string{"Authorization": "Bearer supersecret"},
		Body:    []byte(`{"amount":10}`),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.DoubleSpend {
		t.Fatalf("false positive DoubleSpend: %+v", report.Findings)
	}
	if report.Overdraft {
		t.Fatalf("false positive Overdraft: %+v", report.Findings)
	}
	if report.IdempotencyMissing {
		t.Fatalf("false positive IdempotencyMissing: %+v", report.Findings)
	}
	// All attempts should be 2xx (idempotent replay is also success).
	for _, a := range report.Attempts {
		if a.Status < 200 || a.Status > 299 {
			t.Fatalf("unexpected status %d err=%s body=%s", a.Status, a.Err, a.Body)
		}
	}
	// The key assertion: no double spend / overdraft / missing idempotency.
	// Successes may be 8 because idempotent replays are still 2xx responses;
	// the important signal is that transaction ids/balances show one side effect.
	if report.Successes != 8 {
		t.Fatalf("successes=%d want 8 (all idempotent 2xx responses)", report.Successes)
	}
}

func TestRunNoIdempotencyDetected(t *testing.T) {
	srv := newNoIdempotencyBank(100) // enough balance so all debits succeed
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		Concurrency:             6,
		Timeout:                 2 * time.Second,
		IdempotencyHeader:       "Idempotency-Key",
		IdempotencyKey:          "same-key-noidem",
		SecondBurstDistinctKeys: true,
	}, Request{
		Method: http.MethodPost,
		URL:    srv.URL + "/transfer",
		Body:   []byte(`{"amount":10}`),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !report.DoubleSpend {
		t.Fatalf("expected DoubleSpend for no-idempotency server: %+v", report.Findings)
	}
	if !report.IdempotencyMissing {
		t.Fatalf("expected IdempotencyMissing: %+v", report.Findings)
	}
	if !hasFindingKind(report.Findings, "idempotency_missing") {
		t.Fatalf("missing idempotency_missing finding: %+v", report.Findings)
	}
	// Should have two bursts.
	var same, distinct int
	for _, a := range report.Attempts {
		switch a.Burst {
		case "same-key":
			same++
		case "distinct-key":
			distinct++
		}
	}
	if same != 6 || distinct != 6 {
		t.Fatalf("burst counts same=%d distinct=%d want 6/6", same, distinct)
	}
}

func TestTimingSkewStats(t *testing.T) {
	srv := newSafeBank(1000)
	defer srv.Close()

	report, err := Run(context.Background(), Config{
		Concurrency: 8,
		Timeout:     2 * time.Second,
	}, Request{
		Method: http.MethodPost,
		URL:    srv.URL + "/transfer",
		Body:   []byte(`{"amount":1}`),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	s := report.TimingSkewUS
	if s.Count <= 0 {
		t.Fatalf("skew count=%d want >0", s.Count)
	}
	if s.MinUS < 0 || s.MaxUS < 0 || s.MeanUS < 0 || s.StddevUS < 0 {
		t.Fatalf("negative skew stats: %+v", s)
	}
	if s.MinUS > s.MaxUS {
		t.Fatalf("min > max: %+v", s)
	}
	if s.MeanUS < s.MinUS || s.MeanUS > s.MaxUS {
		t.Fatalf("mean out of range: %+v", s)
	}
}

func TestRunValidation(t *testing.T) {
	// A nil context is the input under test: Run must reject it, not panic.
	_, err := Run(nil, Config{}, Request{URL: "http://example.com"}) //nolint:staticcheck // SA1012: nil context is the case being tested.
	if err == nil {
		t.Fatal("expected error for nil context")
	}
	_, err = Run(context.Background(), Config{}, Request{})
	if err == nil {
		t.Fatal("expected error for empty URL")
	}
	_, err = Run(context.Background(), Config{}, Request{Method: "TRACE", URL: "http://example.com"})
	if err == nil {
		t.Fatal("expected error for unsupported method")
	}
}

// A burst whose requests never reach the server proves nothing: Run must
// report the transport failure instead of returning a clean-looking report.
func TestRunSurfacesTransportFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	url := srv.URL
	srv.Close() // every dial is refused from here on

	rep, err := Run(context.Background(), Config{Concurrency: 3, Timeout: 2 * time.Second},
		Request{Method: http.MethodPost, URL: url})
	if err == nil {
		t.Fatal("Run returned no error when every attempt failed to connect")
	}
	if !strings.Contains(err.Error(), "attempts failed") {
		t.Fatalf("error = %v", err)
	}
	if rep == nil || len(rep.Attempts) != 3 {
		t.Fatalf("report = %+v, want the 3 partial attempts", rep)
	}
	for _, a := range rep.Attempts {
		if a.Err == "" {
			t.Fatalf("attempt %d has no error: %+v", a.Index, a)
		}
	}
}
