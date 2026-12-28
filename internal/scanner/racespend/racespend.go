package racespend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBodyBytes bounds how much of a response body is read into memory.
	// It prevents a misbehaving server from exhausting memory during a
	// burst test. The hash is computed over the bytes that were read.
	MaxBodyBytes = 64 << 10 // 64 KiB

	// MaxAttempts bounds total requests Run may issue (main burst plus
	// any optional distinct-key bursts). This keeps the tester from
	// being turned into an accidental load generator.
	MaxAttempts = 512

	// DefaultConcurrency is used when Config.Concurrency is zero.
	DefaultConcurrency = 8

	// DefaultTimeout is used when Config.Timeout is zero.
	DefaultTimeout = 10 * time.Second
)

// Request describes one transfer-shaped HTTP request to replay as a
// synchronized burst. Body is copied per attempt so callers can reuse it.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// Config controls a race-spend campaign.
type Config struct {
	// Concurrency is the number of workers (and simultaneous requests)
	// in each burst. Zero uses DefaultConcurrency.
	Concurrency int
	// Repeats is how many same-key bursts to run. Zero uses 1.
	// Each repeat is an independent synchronized burst; attempts are
	// aggregated into one report.
	Repeats int
	// Timeout applies to the HTTP client when no Client is supplied.
	Timeout time.Duration
	// IdempotencyHeader is the header name carrying the idempotency key
	// (for example "Idempotency-Key"). Empty disables key injection.
	IdempotencyHeader string
	// IdempotencyKey is the key reused across the main burst. When
	// IdempotencyHeader is set and this is empty, Run generates a
	// deterministic per-run key.
	IdempotencyKey string
	// SecondBurstDistinctKeys runs one additional burst after the main
	// burst where every worker gets a distinct idempotency key. This
	// distinguishes "server rejects duplicates correctly" from "server
	// serializes all writes" and helps confirm missing idempotency.
	SecondBurstDistinctKeys bool
	// Client is the HTTP client to use. When nil, Run constructs one
	// with a transport pre-warmed for the configured concurrency.
	Client *http.Client
}

// Attempt records one observed HTTP response.
type Attempt struct {
	Index     int           `json:"index"`
	Burst     string        `json:"burst"` // "same-key" or "distinct-key"
	Method    string        `json:"method"`
	URL       string        `json:"url"`
	Status    int           `json:"status"`
	Latency   time.Duration `json:"latency"`
	BodyHash  string        `json:"body_hash"`
	Body      string        `json:"body"` // sanitized, bounded excerpt
	Err       string        `json:"err,omitempty"`
	StartedAt time.Time     `json:"started_at"`
	// parsed balance/amount values when present in a JSON body; nil when absent.
	Balance *float64 `json:"balance,omitempty"`
	Amount  *float64 `json:"amount,omitempty"`
	TxnID   string   `json:"txn_id,omitempty"`
}

// Stats summarizes timing skew measurements in microseconds.
type Stats struct {
	Count    int     `json:"count"`
	MinUS    float64 `json:"min_us"`
	MaxUS    float64 `json:"max_us"`
	MeanUS   float64 `json:"mean_us"`
	StddevUS float64 `json:"stddev_us"`
}

// Finding is a human-readable detection result.
type Finding struct {
	Kind     string `json:"kind"`     // double_spend, overdraft, idempotency_missing
	Severity string `json:"severity"` // high, medium
	Message  string `json:"message"`
	Evidence []int  `json:"evidence,omitempty"` // attempt indexes
}

// Report is the outcome of a race-spend campaign.
type Report struct {
	Attempts              []Attempt `json:"attempts"`
	Successes             int       `json:"successes"`
	DistinctSuccessBodies int       `json:"distinct_success_bodies"`
	// DoubleSpend is true when more than one 2xx response was observed
	// for a transfer that must be accepted once under the same
	// idempotency key. Evidence is stronger when response bodies/txn ids
	// differ, indicating distinct side effects.
	DoubleSpend bool `json:"double_spend"`
	// Overdraft is true when observed balances go below zero or the
	// number/value of successful debits exceeds what the reported
	// balance allows. It is only reported when the response bodies
	// expose balance/amount fields; absence of those fields is not
	// treated as overdraft.
	Overdraft bool `json:"overdraft"`
	// IdempotencyMissing is true when the same idempotency key produced
	// more than one successful side effect, or when the server accepted
	// a request without an idempotency key while idempotency was
	// configured for the test.
	IdempotencyMissing bool      `json:"idempotency_missing"`
	TimingSkewUS       Stats     `json:"timing_skew_us"`
	Findings           []Finding `json:"findings,omitempty"`
}

// Run executes a synchronized transfer burst and evaluates the responses
// for financial race conditions and idempotency failures.
//
// Synchronization model:
//   - One worker goroutine per concurrent attempt is started up front.
//   - Each worker performs a cheap pre-warm request (HEAD, falling back
//     to the configured method) so the transport establishes a TCP/TLS
//     connection before the measured burst. This makes the release gate,
//     not connection setup, the dominant synchronizer.
//   - Workers then block on a single channel gate. Run closes the gate
//     only after all workers have reported ready, so the burst starts as
//     tightly as the scheduler allows.
//   - Every worker records a monotonic start time and latency. Timing
//     skew is computed from completion times relative to the earliest
//     completion in the burst, reported in microseconds.
//
// Detection rules (applied by analyze):
//   - double_spend: in the same-key burst, more than one 2xx response
//     indicates the server accepted the same transfer more than once.
//     Distinct body hashes or distinct transaction ids strengthen the
//     signal (separate side effects, not just a replayed response).
//   - overdraft: if JSON bodies expose numeric "balance" fields, any
//     negative balance is an overdraft. If they expose "amount" and a
//     starting balance can be inferred (max observed balance + amount of
//     a success that produced it is not reliable, so we only use direct
//     evidence: negative balance, or more successful debits than the
//     smallest non-negative balance trajectory allows when balances are
//     present on successes). Missing fields never trigger this rule.
//   - idempotency_missing: same-key burst produced >1 successful side
//     effect (same as double spend but classified for idempotency), or
//     a request sent without an idempotency key was accepted as a
//     distinct success during the distinct-key burst while same-key
//     burst was also accepted more than once.
func Run(ctx context.Context, cfg Config, req Request) (*Report, error) {
	if ctx == nil {
		return nil, errors.New("racespend: nil context")
	}
	if strings.TrimSpace(req.URL) == "" {
		return nil, errors.New("racespend: request URL is empty")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodPost
	}
	req.Method = method
	if err := validateMethod(method); err != nil {
		return nil, err
	}

	cfg = normalizeConfig(cfg)
	total := cfg.Concurrency * cfg.Repeats
	if cfg.SecondBurstDistinctKeys {
		total += cfg.Concurrency
	}
	if total > MaxAttempts {
		return nil, fmt.Errorf("racespend: total attempts %d exceeds limit %d", total, MaxAttempts)
	}

	client, ownsTransport, err := buildClient(cfg)
	if err != nil {
		return nil, err
	}
	if ownsTransport {
		defer closeIdle(client)
	}

	report := &Report{}

	// Main burst(s): same idempotency key for every worker in a burst.
	sameKey := cfg.IdempotencyKey
	if cfg.IdempotencyHeader != "" && sameKey == "" {
		sameKey = "racespend-" + shortHash(req.Method+"|"+req.URL)
	}
	for r := 0; r < cfg.Repeats; r++ {
		burstName := "same-key"
		if cfg.Repeats > 1 {
			burstName = fmt.Sprintf("same-key-%d", r+1)
		}
		key := sameKey
		sameAttempts, skew, err := runBurst(ctx, client, cfg, req, burstName, func(i int) string {
			return key
		})
		if err != nil {
			return nil, err
		}
		base := len(report.Attempts)
		for i := range sameAttempts {
			sameAttempts[i].Index = base + i
		}
		report.Attempts = append(report.Attempts, sameAttempts...)
		if r == 0 {
			report.TimingSkewUS = skew
		} else {
			report.TimingSkewUS = mergeSkew(report.TimingSkewUS, skew)
		}
	}

	// Optional second burst: distinct key per worker. This confirms the
	// endpoint actually processes distinct requests (so a single success
	// in the first burst isn't just "server dropped everything").
	if cfg.SecondBurstDistinctKeys && cfg.IdempotencyHeader != "" {
		distinctAttempts, _, err := runBurst(ctx, client, cfg, req, "distinct-key", func(i int) string {
			return fmt.Sprintf("%s-distinct-%d", sameKey, i)
		})
		if err != nil {
			return nil, err
		}
		// Re-index to keep indexes unique across bursts.
		base := len(report.Attempts)
		for i := range distinctAttempts {
			distinctAttempts[i].Index = base + i
		}
		report.Attempts = append(report.Attempts, distinctAttempts...)
	}

	// Transport failures are not findings: a burst where requests never got a
	// response proves nothing about the target and must not be reported as a
	// clean success (the engine would otherwise count it as a healthy step).
	if failed, first := failedAttempts(report.Attempts); failed > 0 {
		return report, fmt.Errorf("racespend: %d of %d attempts failed: %s", failed, len(report.Attempts), first)
	}

	analyze(report, cfg)
	return report, nil
}

// failedAttempts counts attempts that never produced an HTTP response and
// returns the first error message.
func failedAttempts(attempts []Attempt) (int, string) {
	n := 0
	first := ""
	for _, a := range attempts {
		if a.Err == "" {
			continue
		}
		n++
		if first == "" {
			first = a.Err
		}
	}
	return n, first
}

func normalizeConfig(cfg Config) Config {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.Concurrency > MaxAttempts {
		cfg.Concurrency = MaxAttempts
	}
	if cfg.Repeats <= 0 {
		cfg.Repeats = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	cfg.IdempotencyHeader = strings.TrimSpace(cfg.IdempotencyHeader)
	return cfg
}

func validateMethod(method string) error {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return nil
	default:
		return fmt.Errorf("racespend: unsupported method %q", method)
	}
}

func buildClient(cfg Config) (*http.Client, bool, error) {
	if cfg.Client != nil {
		return cfg.Client, false, nil
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          cfg.Concurrency,
		MaxIdleConnsPerHost:   cfg.Concurrency,
		MaxConnsPerHost:       cfg.Concurrency,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{Transport: tr, Timeout: cfg.Timeout}, true, nil
}

func closeIdle(c *http.Client) {
	type idleCloser interface {
		CloseIdleConnections()
	}
	if c == nil {
		return
	}
	if tr, ok := c.Transport.(idleCloser); ok {
		tr.CloseIdleConnections()
	}
}

func runBurst(ctx context.Context, client *http.Client, cfg Config, req Request, burst string, keyFn func(int) string) ([]Attempt, Stats, error) {
	n := cfg.Concurrency
	attempts := make([]Attempt, n)
	for i := range attempts {
		attempts[i] = Attempt{Index: i, Burst: burst, Method: req.Method, URL: req.URL}
	}

	gate := make(chan struct{})
	ready := make(chan struct{}, n)
	errCh := make(chan error, n)

	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			key := ""
			if keyFn != nil {
				key = keyFn(idx)
			}

			// Pre-warm: establish a connection so the measured request
			// does not pay TCP/TLS setup. Errors here are non-fatal; the
			// measured attempt will report the real failure.
			prewarm(ctx, client, req)

			// Signal readiness, then wait for the release gate.
			ready <- struct{}{}
			select {
			case <-ctx.Done():
				attempts[idx].Err = ctx.Err().Error()
				errCh <- ctx.Err()
				return
			case <-gate:
			}

			attempts[idx] = doAttempt(ctx, client, req, cfg, burst, idx, key)
		}(i)
	}

	// Wait for all workers to be ready (or context cancellation).
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			// Release any workers that already reached the gate so they exit.
			closeGate(gate)
			wg.Wait()
			return attempts, Stats{}, ctx.Err()
		case <-ready:
		}
	}
	// Release the burst.
	closeGate(gate)
	wg.Wait()

	// If context was cancelled, surface it.
	select {
	case err := <-errCh:
		// Keep partial results but return the error for caller awareness.
		return attempts, computeSkew(attempts), err
	default:
	}
	return attempts, computeSkew(attempts), nil
}

func closeGate(ch chan struct{}) {
	// Safe close: the gate is closed exactly once by the coordinator.
	select {
	case <-ch:
		// already closed
	default:
		close(ch)
	}
}

func prewarm(ctx context.Context, client *http.Client, req Request) {
	// Use HEAD to avoid triggering side effects during warmup. Some
	// servers reject HEAD; fall back to a GET with no body. Never use the
	// transfer method/body for warmup.
	method := http.MethodHead
	warmReq, err := http.NewRequestWithContext(ctx, method, req.URL, nil)
	if err != nil {
		return
	}
	copySafeHeaders(warmReq.Header, req.Headers)
	resp, err := client.Do(warmReq)
	if err != nil {
		// Fallback: try GET to establish the connection at least.
		warmReq2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
		if err2 != nil {
			return
		}
		copySafeHeaders(warmReq2.Header, req.Headers)
		resp2, err2 := client.Do(warmReq2)
		if err2 == nil {
			drainAndClose(resp2.Body)
		}
		return
	}
	drainAndClose(resp.Body)
}

func doAttempt(ctx context.Context, client *http.Client, req Request, cfg Config, burst string, idx int, key string) Attempt {
	a := Attempt{
		Index:  idx,
		Burst:  burst,
		Method: req.Method,
		URL:    req.URL,
	}

	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bodyReader)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	copySafeHeaders(httpReq.Header, req.Headers)
	if cfg.IdempotencyHeader != "" && key != "" {
		httpReq.Header.Set(cfg.IdempotencyHeader, key)
	}
	// Ensure a content type for bodies when caller didn't set one.
	if len(req.Body) > 0 && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	start := time.Now()
	a.StartedAt = start
	resp, err := client.Do(httpReq)
	a.Latency = time.Since(start)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	defer drainAndClose(resp.Body)

	limited := io.LimitReader(resp.Body, MaxBodyBytes)
	body, readErr := io.ReadAll(limited)
	if readErr != nil {
		a.Err = "read body: " + readErr.Error()
		// Still record status/hash of what we got.
	}
	a.Status = resp.StatusCode
	sum := sha256.Sum256(body)
	a.BodyHash = hex.EncodeToString(sum[:])
	a.Body = sanitizeBodyExcerpt(body, 512)
	a.Balance, a.Amount, a.TxnID = extractFinancialFields(body)
	return a
}

func drainAndClose(rc io.ReadCloser) {
	if rc == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, 1<<20))
	_ = rc.Close()
}

// copySafeHeaders copies headers but skips hop-by-hop/unsafe ones that
// would break the request or leak transport details. Values are copied
// verbatim; sanitization happens only in reports.
func copySafeHeaders(dst http.Header, src map[string]string) {
	for k, v := range src {
		if k == "" {
			continue
		}
		ck := http.CanonicalHeaderKey(k)
		switch ck {
		case "Host", "Content-Length", "Connection", "Transfer-Encoding":
			continue
		}
		dst.Set(ck, v)
	}
}
