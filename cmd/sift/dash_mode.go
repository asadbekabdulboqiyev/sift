package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/dashboard"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/health"
	"github.com/asadbekabdulboqiyev/sift/internal/license"
	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	prom "github.com/asadbekabdulboqiyev/sift/internal/metrics/exporter"
	"github.com/asadbekabdulboqiyev/sift/internal/otel"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// approvedDashDialClass is the single seam between browser-supplied target
// classification and the engine's dial-time control. It exists so the launcher
// can refuse a run whose target cannot be classified, without starting the
// dashboard server in the test. The error must abort before any socket control
// is built; ClassPublic on error must never reach authz.DialControl.
func approvedDashDialClass(targetURL string) (authz.Class, error) {
	class, err := dashboard.RunTargetClassStrict(targetURL)
	if err != nil {
		return authz.ClassPublic, fmt.Errorf("classify run target %q: %w", targetURL, err)
	}
	return class, nil
}

// runWithDashboard starts the real-time web dashboard and serves live JSON
// telemetry built from the actual load engine (no simulation). The run is
// started from the browser's Start button using the CLI-provided scenario as
// the default configuration.
func runWithDashboard(scenario *config.Scenario, dashListen, reportDir string, dashAuth dashboard.AuthOptions, dashMode string, dlpEnabled bool) {
	srv := dashboard.NewServer()
	srv.SetVersion(buildVersion)
	// Enterprise API routes answer 403 with a stable license_required JSON
	// unless the active license unlocks their feature. Same check as the
	// requireEnterprise CLI gate, injected so the dashboard stays
	// license-agnostic.
	srv.SetEnterpriseGate(func(feature string) error {
		st, err := license.StatusNow(time.Now().UTC())
		if err != nil {
			return fmt.Errorf("license: %w", err)
		}
		if st.Valid && st.Enabled(license.Feature(feature)) {
			return nil
		}
		reason := "no Enterprise license is active"
		if st.Reason != "" {
			reason = st.Reason
		}
		return fmt.Errorf("%q is an Enterprise feature and is not unlocked: %s", feature, reason)
	})
	srv.SetMode(dashMode)
	if p := otel.Global(); p != nil {
		srv.SetTracingMiddleware(p.Middleware)
	}
	bridge := dashboard.NewEngineBridge(srv)

	var (
		mu      sync.Mutex
		cancel  context.CancelFunc
		running bool
		sla     = scenario.SLA
	)

	// /metrics mirrors the active run; declared here so the command handler can
	// feed it without waiting for the first run.
	selfMetrics := prom.NewMetrics()

	// Command handler — start/stop from the browser.
	srv.SetCommandHandler(func(cmd string, args map[string]interface{}) {
		switch cmd {
		case "start":
			mu.Lock()
			if running {
				mu.Unlock()
				return
			}
			running = true
			mu.Unlock()

			// Build run config from CLI flags, merged with browser overrides.
			cfg := &dashboard.RunConfig{
				TargetURL:       targetDisplay(scenario),
				Users:           scenario.Profile.Users,
				DurationSeconds: scenario.Profile.TotalDuration(),
				Method: func() string {
					if len(scenario.Steps) > 0 {
						return scenario.Steps[0].Method
					}
					return "GET"
				}(),
				Protocol: func() string {
					if len(scenario.Steps) > 0 && scenario.Steps[0].Type == "http3" {
						return "http3"
					}
					return ""
				}(),
				InsecureSkipVerify: scenario.Profile.InsecureSkipVerify,
			}
			if argv, ok := args["config"].(map[string]interface{}); ok {
				if v := getS(argv, "target_url"); v != "" {
					cfg.TargetURL = v
				}
				if v := getI(argv, "users"); v > 0 {
					cfg.Users = v
				}
				if v := getI(argv, "duration_seconds"); v > 0 {
					cfg.DurationSeconds = v
				}
				if v := getI(argv, "rps"); v > 0 {
					cfg.RPS = v
					cfg.RateLimit = v
				} else if v := getI(argv, "rate_limit"); v > 0 {
					cfg.RateLimit = v
					cfg.RPS = v
				}
				if v := getS(argv, "method"); v != "" {
					cfg.Method = v
				}
				if v := getS(argv, "protocol"); v != "" {
					cfg.Protocol = v
				}
				if v, ok := argv["insecure_skip_verify"].(bool); ok {
					cfg.InsecureSkipVerify = v
				}
			}
			switch cfg.Protocol {
			case "", "http", "http3":
			default:
				bridge.RunFailed(fmt.Errorf("unsupported protocol %q (use http or http3)", cfg.Protocol))
				mu.Lock()
				running = false
				mu.Unlock()
				return
			}

			bridge.StartRun(cfg)

			// Build a fresh scenario from the (possibly overridden) config.
			stepType := ""
			if cfg.Protocol == "http3" {
				stepType = "http3"
			}
			profile := "steady"
			targetRPS := 0
			if cfg.RPS > 0 {
				profile = "constant-rps"
				targetRPS = cfg.RPS
			}
			sc, err := quickScenarioTyped(
				scenario.Name, cfg.TargetURL, cfg.Method, "", headerFlags{},
				profile, cfg.Users, cfg.DurationSeconds,
				0, 0, 0, 0, 0, 0, targetRPS, scenario.Profile.Timeout, true, stepType,
			)
			if err != nil {
				bridge.RunFailed(err)
				mu.Lock()
				running = false
				mu.Unlock()
				return
			}
			sc.Profile.InsecureSkipVerify = cfg.InsecureSkipVerify
			sc.SLA = sla

			runCtx, runCancel := context.WithCancel(context.Background())
			mu.Lock()
			cancel = runCancel
			mu.Unlock()

			// Re-apply the target's approved class at dial time: a name
			// classified in the handler can resolve to a more restrictive
			// address by the time the engine connects (DNS rebinding).
			// A classification failure is a hard refusal: no engine (and no
			// fallback-class dial control) is installed for this run.
			class, err := approvedDashDialClass(cfg.TargetURL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  ✗ Run refused: %v\n", err)
				bridge.RunFailed(err)
				runCancel()
				mu.Lock()
				running = false
				mu.Unlock()
				return
			}
			control := authz.DialControl(class)
			e, err := engine.NewWithControl(sc, control)
			if err != nil {
				bridge.RunFailed(err)
				runCancel()
				mu.Lock()
				running = false
				mu.Unlock()
				return
			}

			fmt.Printf("  ▶ Run started: %s (%d users, %ds)\n", cfg.TargetURL, cfg.Users, cfg.DurationSeconds)

			// Stream telemetry live WHILE the engine runs (~ real-time).
			streamStop := make(chan struct{})
			streamDone := make(chan struct{})
			go streamTelemetry(bridge, e, sc, selfMetrics, streamStop, streamDone)

			// Run the engine in the background. In the banking posture the
			// run also samples responses for cardholder/PII leaks; the saved
			// report carries the redacted verdict.
			go func() {
				runOpts := engine.RunOptions{Out: io.Discard, Quiet: true}
				var dlp *bankdlp.Watch
				if dlpEnabled {
					dlp = &bankdlp.Watch{}
					runOpts.ResponseDLP = dlp.Inspect
				}
				telemetry, runErr := e.Run(runCtx, runOpts)
				close(streamStop) // stop the live streamer
				<-streamDone      // join it: no tick may land after the terminal state
				if runErr != nil {
					// User-initiated stop cancels the context; keep partial results.
					if bridge.IsStopped() || errors.Is(runErr, context.Canceled) {
						bridge.PushSnapshot(snapshotFromTelemetry(e, sc))
						bridge.RunComplete()
						mu.Lock()
						running = false
						mu.Unlock()
						if telemetry != nil {
							r := report.Build(telemetry, sc)
							dlpSLA(&r, dlp)
							if _, err := r.SaveJSON(reportDir); err == nil {
								_, _ = r.SaveTXT(reportDir)
							}
						}
						return
					}
					bridge.RunFailed(runErr)
					mu.Lock()
					running = false
					mu.Unlock()
					return
				}
				// Final snapshot + complete (push through bridge so history gets real metrics).
				bridge.PushSnapshot(snapshotFromTelemetry(e, sc))
				bridge.RunComplete()
				mu.Lock()
				running = false
				mu.Unlock()

				// Persist a report so it is not lost.
				r := report.Build(telemetry, sc)
				dlpSLA(&r, dlp)
				dlpCleanNote(dlp)
				if _, err := r.SaveJSON(reportDir); err == nil {
					_, _ = r.SaveTXT(reportDir)
				}
			}()
		case "stop":
			mu.Lock()
			c := cancel
			mu.Unlock()
			if c != nil {
				c()
			}
			bridge.StopRun()
			fmt.Println("  ⏹ Run stopped")
		}
	})

	if !dashboard.IsLoopbackAddr(dashListen) && !dashAuth.HasCredentials() && !dashAuth.AllowAnonymous {
		fmt.Fprintln(os.Stderr, "FATAL: dashboard is listening on a non-loopback interface with NO authentication.")
		fmt.Fprintln(os.Stderr, "The control API can start/stop real load runs, so it must be locked down.")
		fmt.Fprintln(os.Stderr, "Pass --dashboard-auth-token (or --dashboard-auth-api-key), bind a loopback")
		fmt.Fprintln(os.Stderr, "address (--listen 127.0.0.1:8888), or pass --dashboard-insecure to acknowledge the risk.")
		exitProcess(1)
	}
	// Single-operator local auth only. Multi-user RBAC/OIDC/SSO governance is
	// exclusive to AEGIS-CORE Enterprise.
	var auth *dashboard.Auth
	switch {
	case dashAuth.HasCredentials():
		auth = srv.ApplyAuth(dashAuth)
		defer auth.Close()
		fmt.Printf("  🔒 Control API protected (tokens=%d api-keys=%d origins=%d)\n",
			len(dashAuth.Tokens), len(dashAuth.APIKeyHashes), len(dashAuth.AllowedOrigins))
	case !dashboard.IsLoopbackAddr(dashListen):
		fmt.Fprintln(os.Stderr, "WARNING: dashboard is listening on a non-loopback interface with NO authentication (--dashboard-insecure).")
		fmt.Fprintln(os.Stderr, "Anyone who can reach this address can start/stop load runs. Publish the port on loopback only.")
	}

	// Operations endpoints for orchestrators and Prometheus.
	checker := health.NewChecker()
	checker.Register("dashboard", func(context.Context) error { return nil })
	srv.SetHealthHandlers(checker.LivenessHandler(), checker.ReadinessHandler())
	srv.SetMetricsHandler(selfMetrics.Handler())

	fmt.Println("╔═══════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Sift dashboard — real-time load telemetry             ║")
	fmt.Println("╚═══════════════════════════════════════════════════════════════╝")
	fmt.Printf("  Dashboard : http://%s\n", dashListen)
	fmt.Printf("  Default   : %s (%d users, %ds)\n", targetDisplay(scenario), scenario.Profile.Users, scenario.Profile.TotalDuration())
	fmt.Println("  Open the URL in a browser and press Start.")
	fmt.Println()

	srv.SetRunState(&dashboard.RunState{
		Status: "idle",
		Config: &dashboard.RunConfig{
			TargetURL:       targetDisplay(scenario),
			Users:           scenario.Profile.Users,
			DurationSeconds: scenario.Profile.TotalDuration(),
			Method: func() string {
				if len(scenario.Steps) > 0 {
					return scenario.Steps[0].Method
				}
				return "GET"
			}(),
		},
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		mu.Lock()
		if cancel != nil {
			cancel()
		}
		mu.Unlock()
		exitProcess(0)
	}()

	// http.Server with explicit bounds on every request phase: a slowloris-style
	// client must not be able to hold a handler goroutine open forever, and a
	// stalled backend must not pin a connection indefinitely. MaxHeaderBytes
	// caps header-driven memory amplification. The 60s WriteTimeout leaves room
	// for the 30s audit360 event stream; WebSocket connections are hijacked and
	// therefore exempt from the server write deadline.
	dashSrv := &http.Server{
		Addr:              dashListen,
		Handler:           srv,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20, // 1 MiB
	}
	if err := dashSrv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "dashboard server failed: %v\n", err)
		exitProcess(1)
	}
}

// streamTelemetry samples the engine's live Telemetry and pushes snapshots to
// the WebSocket server at a fixed interval until streamStop is closed. It also
// mirrors the run totals into selfMetrics so the dashboard's own /metrics
// endpoint reflects the active run: whole deltas are added per tick, and the
// tick's average latency is recorded once (the resulting histogram stays
// truthful for the distribution's average and total, while its sample count is
// per-tick rather than per-request).
func streamTelemetry(bridge *dashboard.EngineBridge, e *engine.Engine, sc *config.Scenario, selfMetrics *prom.Metrics, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var lastCount, lastErr uint64
	var lastSum uint64 // nanosecond cumulative latency
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			bridge.PushSnapshot(snapshotFromTelemetry(e, sc))
			if selfMetrics == nil {
				continue
			}
			t, ok := engineTelemetry(e)
			if !ok {
				continue
			}
			snap := t.Overall.Latency.Snapshot()
			if d := snap.Count - lastCount; d > 0 {
				// d > 0 is guaranteed by the branch condition.
				selfMetrics.IncRequestsN(d)
				selfMetrics.ObserveLatency(time.Duration((snap.Sum - lastSum) / d)) // #nosec G115 -- latency/duration values are bounded in practice
			}
			if d := t.TotalErrors() - lastErr; d > 0 {
				selfMetrics.IncErrorsN(d)
			}
			lastCount, lastErr, lastSum = snap.Count, t.TotalErrors(), snap.Sum
		}
	}
}

// snapshotFromTelemetry converts the engine's live Telemetry into a dashboard
// LiveSnapshot for WebSocket broadcast.
func snapshotFromTelemetry(e *engine.Engine, sc *config.Scenario) *dashboard.LiveSnapshot {
	t, ok := engineTelemetry(e)
	if !ok {
		return &dashboard.LiveSnapshot{
			Timestamp:   time.Now(),
			ActiveUsers: sc.Profile.Users,
			StatusCodes: map[int]uint64{},
		}
	}

	elapsed := t.Elapsed()
	elapsedSec := elapsed.Seconds()
	if elapsedSec <= 0 {
		elapsedSec = 0.001
	}

	reqs := t.TotalRequests()
	errs := t.TotalErrors()
	var errRate float64
	if reqs > 0 {
		errRate = float64(errs) / float64(reqs) * 100
	}

	// Percentiles read live — this runs on every dashboard push, and a full
	// Snapshot copies all 60000 buckets (480KB) on each call.
	lat := t.Overall.Latency
	p50 := lat.Percentile(0.50)
	p95 := lat.Percentile(0.95)
	p99 := lat.Percentile(0.99)

	return &dashboard.LiveSnapshot{
		Timestamp:   time.Now(),
		RPS:         float64(reqs) / elapsedSec,
		TotalReq:    reqs,
		TotalErrors: errs,
		ErrorRate:   errRate,
		P50Latency:  p50.Seconds() * 1000,
		P95Latency:  p95.Seconds() * 1000,
		P99Latency:  p99.Seconds() * 1000,
		AvgLatency:  lat.Avg().Seconds() * 1000,
		MaxLatency:  lat.MaxLatency().Seconds() * 1000,
		ActiveUsers: int(t.ActiveUsers.Load()),
		StatusCodes: t.StatusCodes(),
	}
}

// engineTelemetry safely returns the engine's live telemetry if available.
func engineTelemetry(e *engine.Engine) (*metrics.Telemetry, bool) {
	// Engine exposes its telemetry via concurrent-safe accessor methods;
	// telemetry is set at the start of Run.
	t := e.Telemetry()
	if t == nil {
		return nil, false
	}
	return t, true
}

func getS(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func getI(m map[string]interface{}, key string) int {
	if v, ok := m[key]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		}
	}
	return 0
}
