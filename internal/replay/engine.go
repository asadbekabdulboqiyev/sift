package replay

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// ReplayWorker replays a single captured packet stream at configured rate
type ReplayWorker struct { //nolint:revive // reason: renaming exported identifier would break the public API
	id        int
	config    *ReplayConfig
	capture   *Capture
	packets   []*Packet
	stopCh    chan struct{}
	deadline  time.Time
	mu        sync.Mutex
	latencies []time.Duration
	errors    []error
	conn      http.Client
}

// NewReplayWorker creates a new replay worker
func NewReplayWorker(id int, config *ReplayConfig, capture *Capture, packets []*Packet) *ReplayWorker {
	// Build a TLS config that always enforces a safe minimum TLS version.
	tlsCfg := TLSConfigFromKeys(config.TLSKeys, config.SkipTLSVerify)
	if len(config.TLSKeys) == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	transport := &http.Transport{
		TLSClientConfig:    tlsCfg,
		MaxIdleConns:       config.MaxConcurrency,
		IdleConnTimeout:    90 * time.Second,
		DisableCompression: false,
	}
	if config.DialControl != nil {
		// Net.Dialer.Control sees the address after resolution, so the
		// approval is re-applied on every hop's socket, not just at gate time.
		// Default dialer timeouts are kept so controlled replay timing matches
		// the historical bare transport.
		transport.DialContext = (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   config.DialControl,
		}).DialContext
		// Through a proxy the socket reaches the proxy, not the target. Check
		// the destination before allowing that dial; without a control the
		// transport stays direct, exactly as it was before.
		transport.Proxy = authz.ProxyWithControl(http.ProxyFromEnvironment, config.DialControl)
	}

	return &ReplayWorker{
		id:        id,
		config:    config,
		capture:   capture,
		packets:   packets,
		stopCh:    make(chan struct{}),
		latencies: make([]time.Duration, 0, len(packets)),
		conn: http.Client{
			Transport:     transport,
			Timeout:       30 * time.Second,
			CheckRedirect: replayRedirectCheck(config),
		},
	}
}

// Run replays all packets at the configured pacing mode
func (rw *ReplayWorker) Run() error {
	total := len(rw.packets)
	if total == 0 {
		return nil
	}

	// Rate multiplier semantics: rate=1.0 means real-time, rate=10.0 means 10x faster
	if rw.config.RateMultiplier <= 0 {
		rw.config.RateMultiplier = 1.0
	}

	pacing := rw.config.Pacing
	if pacing == "" {
		pacing = PacingTiming
	}

	const (
		// maxPacingGap caps a single captured gap so pathological capture
		// drafts cannot cause dead pauses when replayed at real-time pace.
		maxPacingGap = 5 * time.Second
		// minPacingGap floors gaps to keep replay moving for packets with
		// missing or degenerate timestamps.
		minPacingGap = time.Millisecond
	)

	// Legacy and RPS modes pace at a fixed interval.
	var fixedDelay time.Duration
	switch pacing {
	case PacingRPS:
		rps := rw.config.RPS
		if rps <= 0 {
			rps = 1.0
		}
		fixedDelay = time.Duration(float64(time.Second) / rps)
	case PacingLegacy:
		fixedDelay = time.Duration(float64(time.Second) / rw.config.RateMultiplier)
	}

	var prev time.Time
	for i := 0; i < total; i++ {
		// Respect the configured Duration deadline (see ReplayEngine.Run).
		if !rw.deadline.IsZero() && time.Now().After(rw.deadline) {
			break
		}

		var wait time.Duration
		switch pacing {
		case PacingRPS, PacingLegacy:
			wait = fixedDelay
		default: // PacingTiming
			if i == 0 || prev.IsZero() {
				wait = minPacingGap
			} else {
				gap := rw.packets[i].Timestamp.Sub(prev)
				if gap > maxPacingGap {
					gap = maxPacingGap
				}
				if gap <= 0 {
					wait = minPacingGap
				} else {
					wait = time.Duration(float64(gap) / rw.config.RateMultiplier)
					if wait < minPacingGap {
						wait = minPacingGap
					}
				}
			}
		}

		if err := rw.sleepFor(wait, rw.deadline); err != nil {
			return err
		}
		if !rw.deadline.IsZero() && time.Now().After(rw.deadline) {
			break
		}

		pkt := rw.packets[i]

		start := time.Now()
		err := rw.replayPacket(pkt)
		latency := time.Since(start)

		rw.mu.Lock()
		rw.latencies = append(rw.latencies, latency)
		if err != nil {
			rw.errors = append(rw.errors, err)
		}
		rw.mu.Unlock()

		prev = rw.packets[i].Timestamp
	}
	return nil
}

// sleepFor waits the given duration, interrupting early if Stop() is called or
// if the sleep would run past the deadline. Sleeps never exceed the deadline.
func (rw *ReplayWorker) sleepFor(wait time.Duration, deadline time.Time) error {
	if wait <= 0 {
		return nil
	}
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil
		}
		if wait > remaining {
			wait = remaining
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-rw.stopCh:
		return fmt.Errorf("worker %d stopped", rw.id)
	case <-timer.C:
		return nil
	}
}

// Stop signals the worker to stop
func (rw *ReplayWorker) Stop() {
	close(rw.stopCh)
}

// replayPacket replays a single HTTP request
// redactURLForError drops userinfo, query and fragment from a captured URL so
// tokens carried in them cannot reach error strings, stdout or the JSON report.
func redactURLForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<unparseable URL>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// sanitizeReplayError removes the full captured URL from a net/http error
// string. url.Error renders it as `Verb "URL": ...`, so the quoted original is
// replaced with its redacted form before the error is stored or printed.
func sanitizeReplayError(err error, rawURL string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if quoted := strconv.Quote(rawURL); strings.Contains(msg, quoted) {
		msg = strings.Replace(msg, quoted, strconv.Quote(redactURLForError(rawURL)), 1)
	}
	return fmt.Errorf("%s", msg)
}

func (rw *ReplayWorker) replayPacket(pkt *Packet) error {
	if pkt.Method == "" || pkt.URL == "" {
		return nil // skip non-HTTP packets
	}

	// Apply base URL override if configured. Without an override, replaying a
	// capture's own destinations can reach internal or cloud-metadata endpoints
	// with the captured Authorization/Cookie headers, so require an explicit
	// opt-in before doing so.
	reqURL := pkt.URL
	switch {
	case rw.config.BaseURL != "":
		u, err := url.Parse(pkt.URL)
		if err != nil {
			return fmt.Errorf("parse URL: %w", err)
		}
		base, err := url.Parse(rw.config.BaseURL)
		if err != nil {
			return fmt.Errorf("parse base URL: %w", err)
		}
		u.Scheme = base.Scheme
		u.Host = base.Host
		reqURL = u.String()
	case !rw.config.AllowOriginalDestinations:
		return fmt.Errorf("refusing to replay capture-supplied URL %q without --base-url or --allow-original-destinations", redactURLForError(pkt.URL))
	case !strings.Contains(reqURL, "://"):
		// PCAP requests are origin-form ("/path"). The gate derived its
		// approval from the same captured authority, so use it here too; if
		// no authority exists, fail closed instead of letting net/http pick
		// one implicitly.
		resolved, err := capturedDestination(pkt)
		if err != nil {
			return fmt.Errorf("refusing origin-form captured URL: %w", err)
		}
		reqURL = resolved
	}

	// Create HTTP request
	var bodyReader io.Reader
	if len(pkt.Body) > 0 {
		bodyReader = bytes.NewReader(pkt.Body)
	}

	req, err := http.NewRequest(pkt.Method, reqURL, bodyReader)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	// Copy headers (skip host — net/http sets it)
	for k, v := range pkt.Headers {
		if strings.EqualFold(k, "host") || strings.EqualFold(k, "content-length") {
			continue
		}
		for _, val := range v {
			req.Header.Add(k, val)
		}
	}

	// Send request
	resp, err := rw.conn.Do(req)
	if err != nil {
		return sanitizeReplayError(fmt.Errorf("request failed: %w", err), reqURL)
	}
	defer func() { _ = resp.Body.Close() }()

	// Read response body (limit to 1MB)
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	// Store response back on packet
	pkt.Response = &Response{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       respBody,
		Timestamp:  time.Now(),
	}

	// Run assertions
	if rw.config.ValidateResponse && len(rw.config.Assertions) > 0 {
		if err := rw.runAssertions(pkt); err != nil {
			return err
		}
	}

	return nil
}

// runAssertions validates response against configured assertions
func (rw *ReplayWorker) runAssertions(pkt *Packet) error {
	for _, a := range rw.config.Assertions {
		switch a.Type {
		case "status":
			expected, _ := strconv.Atoi(a.Value)
			if pkt.Response.StatusCode != expected {
				return fmt.Errorf("status assertion: expected %d, got %d", expected, pkt.Response.StatusCode)
			}
		case "regex":
			bodyStr := string(pkt.Response.Body)
			matched, _ := regexp.MatchString(a.Value, bodyStr)
			if !matched {
				return fmt.Errorf("regex assertion failed: pattern %s", a.Value)
			}
		case "json_path":
			bodyStr := string(pkt.Response.Body)
			if !strings.Contains(bodyStr, a.Value) {
				return fmt.Errorf("json_path assertion failed: expected %s in response", a.Value)
			}
		case "latency":
			maxMs, _ := strconv.ParseFloat(a.Value, 64)
			// Compare full durations: truncating each sample to whole
			// milliseconds let a 1.9ms response pass a 1ms limit.
			limit := time.Duration(maxMs * float64(time.Millisecond))
			for _, lat := range rw.latencies {
				if lat > limit {
					return fmt.Errorf("latency assertion: max %sms exceeded", a.Value)
				}
			}
		}
	}
	return nil
}

// GetLatencies returns collected latencies (thread-safe)
func (rw *ReplayWorker) GetLatencies() []time.Duration {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	out := make([]time.Duration, len(rw.latencies))
	copy(out, rw.latencies)
	return out
}

// GetErrors returns collected errors (thread-safe)
func (rw *ReplayWorker) GetErrors() []error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	out := make([]error, len(rw.errors))
	copy(out, rw.errors)
	return out
}

// --- Replay Engine ----------------------------------------------------------

// ReplayEngine orchestrates multiple workers
type ReplayEngine struct { //nolint:revive // reason: renaming exported identifier would break the public API
	config     *ReplayConfig
	capture    *Capture
	numWorkers int
}

// NewReplayEngine creates a replay engine
func NewReplayEngine(config *ReplayConfig, capture *Capture, numWorkers int) *ReplayEngine {
	if numWorkers <= 0 {
		numWorkers = 1
	}
	return &ReplayEngine{
		config:     config,
		capture:    capture,
		numWorkers: numWorkers,
	}
}

// Run executes the replay and returns results
func (re *ReplayEngine) Run() (*ReplayResult, error) {
	if len(re.capture.Packets) == 0 {
		return nil, fmt.Errorf("no packets to replay")
	}

	// Apply packet filter
	packets := re.capture.Packets
	if re.config.Filter != nil {
		packets = re.capture.Filter(re.config.Filter)
		if len(packets) == 0 {
			return nil, fmt.Errorf("no packets match filter")
		}
	}

	// Split packets among workers
	chunkSize := (len(packets) + re.numWorkers - 1) / re.numWorkers

	result := &ReplayResult{
		Capture:      re.capture,
		Config:       re.config,
		StartTime:    time.Now(),
		TotalPackets: len(packets),
		Errors:       make(map[string]int),
	}

	// Deadline derived from the configured Duration, measured from Run start.
	var deadline time.Time
	if re.config.Duration > 0 {
		deadline = result.StartTime.Add(re.config.Duration)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	allLatencies := make([]time.Duration, 0)
	totalSucceeded := 0
	totalFailed := 0

	// Limit concurrency with semaphore
	sem := make(chan struct{}, re.config.MaxConcurrency)

	for w := 0; w < re.numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			start := workerID * chunkSize
			end := start + chunkSize
			if end > len(packets) {
				end = len(packets)
			}
			if start >= len(packets) {
				return
			}

			worker := NewReplayWorker(workerID, re.config, re.capture, packets[start:end])
			worker.deadline = deadline

			if err := worker.Run(); err != nil {
				mu.Lock()
				result.Errors[err.Error()]++
				mu.Unlock()
			}

			workerLats := worker.GetLatencies()
			workerErrs := worker.GetErrors()

			mu.Lock()
			allLatencies = append(allLatencies, workerLats...)
			totalFailed += len(workerErrs)
			totalSucceeded += len(workerLats) - len(workerErrs)
			mu.Unlock()
		}(w)
	}

	wg.Wait()

	result.EndTime = time.Now()
	result.Replayed = len(allLatencies)
	result.Succeeded = totalSucceeded
	result.Failed = totalFailed
	result.Latencies = allLatencies

	// Calculate latency percentiles
	if len(allLatencies) > 0 {
		sort.Slice(allLatencies, func(i, j int) bool { return allLatencies[i] < allLatencies[j] })
		var sum time.Duration
		for _, l := range allLatencies {
			sum += l
		}
		result.AvgLatency = sum / time.Duration(len(allLatencies))
		result.P50Latency = calcPercentile(allLatencies, 50)
		result.P95Latency = calcPercentile(allLatencies, 95)
		result.P99Latency = calcPercentile(allLatencies, 99)
	}

	return result, nil
}

// ExportJSONToFile writes the replay result as indented JSON to path.
func (re *ReplayResult) ExportJSONToFile(path string) error {
	clean := filepath.Clean(path)
	if dir := filepath.Dir(clean); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	// Encode with the same indentation the inline writer used, then publish.
	// No directory sync: the original exported JSON was file-synced only and
	// this is an operator-facing export that can be regenerated.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(re); err != nil {
		return err
	}
	return shared.Write(clean, buf.Bytes(), 0o600)
}
