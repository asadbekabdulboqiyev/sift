// Package api exposes a small, stable Go library API on top of the
// Sift engine. It is intended for embedding load tests into other
// programs, test suites or custom tooling.
package api

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// SLA defines pass/fail thresholds for a run. A zero field disables that
// specific check. This is an api-local type: external modules cannot import
// internal/config, so the public API must not reference it (filled the
// leak 2026-12-08 — the previous *config.SLA field was unusable outside
// this module and was also never wired into the scenario).
type SLA struct {
	MaxP99Ms        float64
	MaxAvgMs        float64
	MaxErrorRatePct float64
	MinRPS          float64
}

// SLAResult is the outcome of one SLA check (api-local mirror type).
type SLAResult struct {
	Metric string
	Target string
	Actual string
	Pass   bool
}

// Config describes a single load test to run against one HTTP endpoint.
type Config struct {
	URL       string
	Method    string
	Users     int
	Duration  time.Duration
	RPS       int
	Timeout   time.Duration
	KeepAlive bool
	Profile   string
	// Headers are attached to every request sent by the load test.
	Headers map[string]string
	// TLSFingerprint masks the ClientHello as a known client when the target
	// is served over TLS. It is a no-op for plain HTTP targets.
	TLSFingerprint string
	// SLA optionally defines pass/fail thresholds; Result.SLAPassed reports
	// the verdict so callers can fail builds or deployment gates.
	SLA *SLA
}

// Result summarizes a completed load test.
type Result struct {
	TotalRequests uint64
	RPS           float64
	ErrorRatePct  float64
	P50, P95, P99 time.Duration
	Avg, Max      time.Duration
	StatusCodes   map[int]uint64
	Errors        map[string]uint64
	// SLAResults holds per-threshold outcomes (nil when no SLA configured).
	SLAResults []SLAResult
	// SLAPassed is true when every SLA check passed.
	SLAPassed bool
}

// Run executes a load test described by cfg and blocks until it completes or
// ctx is canceled. Profile defaults to "steady"; zero values fall back to 10
// users, a 30 second duration and a 5 second per-request timeout.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	duration := int(cfg.Duration.Seconds())
	if duration <= 0 {
		duration = 30
	}
	timeout := int(cfg.Timeout.Seconds())
	if timeout <= 0 {
		timeout = 5
	}
	users := cfg.Users
	if users <= 0 {
		users = 10
	}
	profile := cfg.Profile
	if profile == "" {
		profile = config.ProfileSteady
	}
	method := cfg.Method
	if method == "" {
		method = "GET"
	}
	keepAlive := cfg.KeepAlive

	prof := config.Profile{
		Type:           profile,
		Users:          users,
		Duration:       duration,
		RPS:            cfg.RPS,
		Timeout:        timeout,
		KeepAlive:      &keepAlive,
		TLSFingerprint: cfg.TLSFingerprint,
	}
	if profile == config.ProfileConstantRPS && cfg.RPS > 0 {
		prof.TargetRPS = cfg.RPS
	}

	sc := &config.Scenario{
		Name:    "api-run",
		Profile: prof,
		Steps: []config.Step{
			{Name: "request", Method: method, URL: cfg.URL, Headers: cfg.Headers},
		},
	}
	if cfg.SLA != nil {
		sc.SLA = &config.SLA{
			MaxP99Ms:        cfg.SLA.MaxP99Ms,
			MaxAvgMs:        cfg.SLA.MaxAvgMs,
			MaxErrorRatePct: cfg.SLA.MaxErrorRatePct,
			MinRPS:          cfg.SLA.MinRPS,
		}
	}
	if err := sc.Normalize(); err != nil {
		return nil, fmt.Errorf("api: invalid config: %w", err)
	}

	eng, err := engine.New(sc)
	if err != nil {
		return nil, fmt.Errorf("api: engine: %w", err)
	}
	tel, err := eng.Run(ctx, engine.RunOptions{Quiet: true, Out: io.Discard})
	if err != nil {
		return nil, fmt.Errorf("api: run: %w", err)
	}
	rep := report.Build(tel, sc)
	res := resultFrom(tel)
	for _, r := range rep.SLA {
		res.SLAResults = append(res.SLAResults, SLAResult{
			Metric: r.Metric,
			Target: r.Target,
			Actual: r.Actual,
			Pass:   r.Pass,
		})
	}
	res.SLAPassed = report.SLAPassed(rep.SLA)
	return res, nil
}

// resultFrom converts engine telemetry into a public Result.
func resultFrom(tel *metrics.Telemetry) *Result {
	reqs := tel.TotalRequests()
	errs := tel.TotalErrors()
	errPct := 0.0
	if reqs > 0 {
		errPct = float64(errs) / float64(reqs) * 100
	}
	snap := tel.Overall.Latency.Snapshot()
	return &Result{
		TotalRequests: reqs,
		RPS:           tel.RPS(),
		ErrorRatePct:  errPct,
		P50:           snap.Percentile(0.50),
		P95:           snap.Percentile(0.95),
		P99:           snap.Percentile(0.99),
		Avg:           snap.Average,
		Max:           snap.Max,
		StatusCodes:   tel.StatusCodes(),
		Errors:        tel.Errors(),
	}
}
