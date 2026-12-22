package dashboardcmd

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/alerting"
	"github.com/asadbekabdulboqiyev/sift/internal/alertwire"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/dashboard"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/health"
	"github.com/asadbekabdulboqiyev/sift/internal/latchsync"
	prom "github.com/asadbekabdulboqiyev/sift/internal/metrics/exporter"
	"github.com/asadbekabdulboqiyev/sift/internal/otel"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/storage"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

// version is overridden at build time via ldflags.
var buildVersion = version.Version

// flagStrings collects a repeatable string flag (e.g. -auth-token a -auth-token b).
type flagStrings []string

func (s *flagStrings) String() string { return strings.Join(*s, ",") }
func (s *flagStrings) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// parseOIDCPairs parses issuer:client_id flag values. It splits on the LAST
// colon so an issuer that is a URL with a port stays intact, e.g.
// "https://issuer.example.com:8443:client-id" -> issuer "https://...:8443",
// client "client-id". Malformed entries are skipped; the last valid pair wins.
// This mirrors dashboardAuthOptions in `sift run --dashboard` so both entry
// points configure OIDC identically.
func parseOIDCPairs(entries []string) (issuer, clientID string) {
	for _, entry := range entries {
		idx := strings.LastIndex(entry, ":")
		if idx <= 0 || idx == len(entry)-1 {
			continue
		}
		issuer = strings.TrimSpace(entry[:idx])
		clientID = strings.TrimSpace(entry[idx+1:])
	}
	return issuer, clientID
}

func isVersionArg(arg string) bool {
	switch arg {
	case "version", "--version", "-version", "-v":
		return true
	}
	return false
}

// Run executes the dashboard CLI with args being the command line after the
// command name. The standalone sift-dashboard binary and `Sift dashboard`
// share it.
func Run(args []string) {
	if len(args) > 0 && isVersionArg(args[0]) {
		fmt.Printf("Sift-dashboard v%s\n", version.Full())
		return
	}
	// Friendly flag errors + consistent help (exit 2 on usage errors).
	fs := flag.NewFlagSet("Sift-dashboard", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	listen := fs.String("listen", "127.0.0.1:8888", "Dashboard listen address")
	var allowedHosts flagStrings
	fs.Var(&allowedHosts, "allowed-host", "Extra Host header name this dashboard answers to, on top of loopback names (repeatable; needed behind a reverse proxy that forwards its own Host)")
	var (
		authTokens  flagStrings
		authAPIKeys flagStrings
		authOrigins flagStrings
		authOIDC    flagStrings
		authRBAC    flagStrings
		authRoleMap flagStrings
	)
	fs.Var(&authTokens, "auth-token", "Bearer token required for the control API (repeatable)")
	fs.Var(&authAPIKeys, "auth-api-key", "SHA-256 hex of an accepted API key (repeatable)")
	fs.Var(&authOrigins, "auth-origin", "Allowed origin for state-changing requests (repeatable; CSRF)")
	fs.Var(&authOIDC, "auth-oidc", "OIDC issuer:client_id pairs for ID token verification (repeatable)")
	fs.Var(&authRBAC, "auth-rbac", "Subject:role1,role2 role assignments (repeatable; requires -auth-oidc)")
	fs.Var(&authRoleMap, "auth-oidc-role-map", "OIDC claim value=local role mapping for claim-derived roles (repeatable; admin targets refused; empty map ignores all claim roles)")
	authRateLimit := fs.Float64("auth-rate-limit", 0, "Per-client-IP request rate limit (0 = disabled)")
	authRateBurst := fs.Int("auth-rate-burst", 0, "Rate limiter bucket capacity (default 1)")
	authTrustProxy := fs.Bool("auth-trust-proxy", false, "Honor X-Forwarded-For / X-Real-IP for the limiter (only behind a trusted proxy)")
	authRBACEnabled := fs.Bool("auth-rbac-enabled", false, "Enable role-based access control for state-changing endpoints")
	insecure := fs.Bool("insecure", false, "Acknowledge running the unauthenticated control API on a non-loopback address (demo only)")
	mode := fs.String("mode", "banking", "Operating posture shown by the UI: banking (all institutional capabilities, default) or standalone (light single-operator view)")
	enterpriseDSN := fs.String("enterprise-dsn", os.Getenv("SIFT_DATABASE_URL"), "PostgreSQL DSN for enterprise HA state (shared emergency latch; default $SIFT_DATABASE_URL; empty disables)")
	otelEnabled := fs.Bool("otel", false, "Enable OpenTelemetry tracing (or set SIFT_OTEL_ENABLED=true)")
	otelEndpoint := fs.String("otel-endpoint", "", "OTLP/HTTP collector host:port (default $OTEL_EXPORTER_OTLP_ENDPOINT)")
	otelSample := fs.Float64("otel-sample", 0, "Trace sampling ratio 0..1 (default 1)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `
╔═══════════════════════════════════════════════════════════════╗
║  Sift dashboard — Real-time Web Dashboard            ║
║                                                               ║
║  • Live RPS sparkline graph                                   ║
║  • Latency percentiles (p50/p95/p99)                         ║
║  • Error rate tracking                                        ║
║  • Worker node monitoring                                     ║
║  • Run history + time-travel replay                           ║
║  • Start/stop runs directly from browser                     ║
║  • One-click VoltStore demo launcher (VeriGate, /admin)      ║
╚═══════════════════════════════════════════════════════════════╝

Usage:
  Sift-dashboard [flags]

Flags:
`)
		cliux.PrintFlagList(os.Stderr, fs)
		fmt.Fprintf(os.Stderr, `
Examples:
  # Start dashboard on default port
  Sift-dashboard

  # Custom port
  Sift-dashboard -listen :9090

  # Locked down with a bearer token (required beyond loopback)
  Sift-dashboard -listen 0.0.0.0:8888 -auth-token 'change-me' -auth-origin https://team.example.com
`)
	}
	cliux.Parse(fs, args, flag.Usage, cliux.Options{
		Command: "dashboard",
		FlagSet: fs,
		Examples: []string{
			"Sift dashboard",
		},
	})

	srv := dashboard.NewServer()
	srv.SetMode(*mode)
	// OpenTelemetry is opt-in: with no endpoint the middleware is never
	// installed and the request path stays exactly as before.
	var tracer *otel.Provider
	otelCfg := otel.ConfigFromEnv()
	if *otelEnabled {
		otelCfg.Enabled = true
	}
	if *otelEndpoint != "" {
		otelCfg.Endpoint = otel.NormalizeEndpoint(*otelEndpoint)
	}
	if *otelSample > 0 {
		otelCfg.SampleRatio = *otelSample
	}
	if otelCfg.Enabled {
		if p, err := otel.Start(context.Background(), otelCfg); err != nil {
			fmt.Fprintf(os.Stderr, "otel: tracing disabled: %v\n", err)
		} else {
			tracer = p
			srv.SetTracingMiddleware(p.Middleware)
			defer func() { _ = p.Shutdown(context.Background()) }()
			fmt.Printf("  Tracing: %s -> %s\n", otelCfg.ServiceName, otelCfg.Endpoint)
		}
	}
	// DNS-rebinding defence: on a loopback bind the Host header must name
	// loopback, so a page on evil.com (resolved to 127.0.0.1) cannot drive the
	// control API. See internal/dashboard/hostgate.go.
	if len(allowedHosts) > 0 {
		srv.SetAllowedHosts(allowedHosts...)
	}
	srv.SetVersion(buildVersion)
	bridge := dashboard.NewEngineBridge(srv)

	// Lifecycle of the currently running engine run (guarded by runMu).
	var (
		runMu     sync.Mutex
		runCancel context.CancelFunc
		runActive bool
	)

	// /metrics mirrors the active run; declared here so the command handler can
	// feed it without waiting for the first run.
	selfMetrics := prom.NewMetrics()

	// Handle commands from browser
	srv.SetCommandHandler(func(cmd string, args map[string]interface{}) {
		switch cmd {
		case "start":
			startRun(bridge, srv, selfMetrics, &runMu, &runActive, &runCancel, args)
		case "stop":
			stopRun(bridge, &runMu, &runCancel)
		}
	})

	oidcIssuer, oidcClientID := parseOIDCPairs(authOIDC)

	authOpts := dashboard.AuthOptions{
		Tokens:         authTokens,
		APIKeyHashes:   authAPIKeys,
		AllowedOrigins: authOrigins,
		RateLimitRPS:   *authRateLimit,
		RateLimitBurst: *authRateBurst,
		TrustProxy:     *authTrustProxy,
		AllowAnonymous: *insecure,
		OIDCIssuer:     oidcIssuer,
		OIDCClientID:   oidcClientID,
		OIDCRoleClaim:  "role",
		OIDCRoleMap:    dashboard.ParseOIDCRoleMap(authRoleMap),
		RBACEnabled:    *authRBACEnabled,
		RBACRole:       authRBAC,
	}
	// Enterprise SSO (LDAP/SAML) is opt-in through SIFT_* environment
	// variables; a partial configuration is a startup error, not a downgrade.
	// One dial guard for the whole process: the emergency latch and the
	// air-gap rule are consulted before every outbound connection.
	authz.SetDialGuard(guard.DialGuard)

	// Enterprise HA: mirror the emergency latch through the shared database so
	// an operator stopping traffic on one replica stops every replica. The hot
	// path keeps reading the in-memory atomic; only the poller touches the DB.
	if dsn := strings.TrimSpace(*enterpriseDSN); dsn != "" {
		pgStore, err := storage.OpenPostgres(context.Background(), storage.PostgresConfig{DSN: dsn})
		if err != nil {
			fmt.Fprintln(os.Stderr, "FATAL: enterprise storage:", err)
			//nolint:gocritic // startup validation; nothing below needs the deferred latch stop
			os.Exit(1)
		}
		defer pgStore.Close()
		stopLatch := latchsync.Install(context.Background(), pgStore, time.Second)
		defer stopLatch()
		fmt.Println("  🔗 Enterprise HA: shared emergency latch enabled")
	}

	// Alerting: internal SMTP relay and/or HMAC-signed webhook, configured from
	// the environment. Enqueue never blocks, so a dead relay cannot slow the
	// control path or the kill switch.
	alertCtx, alertCancel := context.WithCancel(context.Background())
	if d := alerting.FromEnv(); d != nil {
		d.Start(alertCtx)
		alerting.Configure(d)
		alertwire.InstallGuardObserver()
		fmt.Println("  🔔 Alerting enabled (SMTP/webhook)")
	}
	defer func() {
		alertCancel()
		alerting.Wait()
	}()

	if err := authOpts.ApplySSOFromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, "FATAL: SSO configuration:", err)
		//nolint:gocritic // startup validation; the only pending defer is a best-effort pprof shutdown
		os.Exit(1)
	}
	var auth *dashboard.Auth
	switch {
	case authOpts.HasCredentials():
		auth = srv.ApplyAuth(authOpts)
		defer auth.Close()
		fmt.Printf("  🔒 Control API protected (tokens=%d api-keys=%d origins=%d)\n",
			len(authTokens), len(authAPIKeys), len(authOrigins))
	case !dashboard.IsLoopbackAddr(*listen) && !authOpts.AllowAnonymous:
		fmt.Fprintln(os.Stderr, "FATAL: dashboard is listening on a non-loopback interface with NO authentication.")
		fmt.Fprintln(os.Stderr, "The control API can start/stop real load runs, so it must be locked down.")
		fmt.Fprintln(os.Stderr, "Pass -auth-token (or -auth-api-key), bind a loopback address (127.0.0.1:8888),")
		fmt.Fprintln(os.Stderr, "or pass -insecure to acknowledge the risk (publish the port on loopback only).")
		// os.Exit here and the deferred auth.Close() above are in mutually
		// exclusive switch branches; nothing survives to leak when we exit.
		os.Exit(1) //nolint:gocritic // see note above
	case !dashboard.IsLoopbackAddr(*listen):
		fmt.Fprintln(os.Stderr, "WARNING: dashboard is listening on a non-loopback interface with NO authentication (-insecure).")
		fmt.Fprintln(os.Stderr, "Anyone who can reach this address can start/stop load runs. Publish the port on loopback only.")
	}

	// Operations endpoints for orchestrators and Prometheus.
	checker := health.NewChecker()
	checker.Register("dashboard", func(context.Context) error { return nil })
	srv.SetHealthHandlers(checker.LivenessHandler(), checker.ReadinessHandler())
	// Enterprise process metrics: the run telemetry plus the long-lived facts
	// a SOC scrapes. Only collectors whose component exists in this process
	// are registered here; KMS, SIEM and database collectors are registered by
	// deployments that run those components (see docs/ENTERPRISE-ARCHITECTURE.md).
	enterpriseMetrics := prom.NewRegistry()
	prom.RegisterActiveScans(enterpriseMetrics, func() int64 {
		runMu.Lock()
		defer runMu.Unlock()
		if runActive {
			return 1
		}
		return 0
	})
	srv.SetMetricsHandler(prom.Combine(selfMetrics.Handler(), enterpriseMetrics.Handler()))

	fmt.Println("╔═══════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Sift dashboard — real-time load telemetry             ║")
	fmt.Println("╚═══════════════════════════════════════════════════════════════╝")
	fmt.Printf("  Dashboard: http://%s\n", *listen)
	fmt.Println()

	// Graceful shutdown: cancel any in-flight run on SIGINT/SIGTERM.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		runMu.Lock()
		if runCancel != nil {
			runCancel()
		}
		runMu.Unlock()
		fmt.Println("\n  Dashboard shutting down...")
		if tracer != nil {
			_ = tracer.ForceFlush(context.Background())
		}
		os.Exit(0)
	}()

	// Explicit bounds on every phase of a request. ReadHeaderTimeout alone still
	// lets an attacker stream an unbounded request body (slowloris), and without
	// a WriteTimeout a handler that stalls on a backend can pin a connection
	// indefinitely. MaxHeaderBytes caps header-driven memory amplification.
	dashSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20, // 1 MiB
	}
	if err := dashSrv.ListenAndServe(); err != nil {
		log.Fatalf("Dashboard server failed: %v", err)
	}
}

// stepProfileName mirrors config.ProfileStep. startRun shadows the config
// package with its decoded RunConfig, so the value is bound once here.
const stepProfileName = config.ProfileStep

// approvedRunDialClass is the single seam between target classification and
// the engine's dial-time control. It exists so launcher refusal on
// classification failure can be tested without starting the HTTP server.
// The returned error must abort the run before any socket control is built.
func approvedRunDialClass(targetURL string) (authz.Class, error) {
	class, err := dashboard.RunTargetClassStrict(targetURL)
	if err != nil {
		return authz.ClassPublic, fmt.Errorf("classify run target %q: %w", targetURL, err)
	}
	return class, nil
}

// startRun builds a real config.Scenario from the browser's RunConfig and runs
// it on the actual load engine, streaming live telemetry to the dashboard.
func startRun(bridge *dashboard.EngineBridge, srv *dashboard.Server, selfMetrics *prom.Metrics, runMu *sync.Mutex, runActive *bool, runCancel *context.CancelFunc, args map[string]interface{}) {
	runMu.Lock()
	if *runActive {
		runMu.Unlock()
		fmt.Println("  ⚠ Run already in progress — ignoring duplicate start")
		return
	}
	*runActive = true
	runMu.Unlock()

	runCfg := &dashboard.RunConfig{}
	// The browser posts a RunConfig which the server decodes into the config
	// arg; tolerate a raw map too for robustness.
	if raw, ok := args["config"]; ok {
		if rc, ok := raw.(dashboard.RunConfig); ok {
			runCfg = &rc
		} else if m, ok := raw.(map[string]interface{}); ok {
			runCfg = runConfigFromMap(m)
		}
	}

	applyFindLimitPlan(runCfg)

	bridge.StartRun(runCfg)

	sc, err := scenarioFromConfig(runCfg)
	if err != nil {
		fmt.Printf("  ✗ Invalid run config: %v\n", err)
		bridge.RunFailed(err)
		markInactive(runMu, runActive)
		return
	}

	// Classification in the start handler is not enough: DNS may answer
	// differently when the engine actually connects. Carry the approved class
	// into a dial-time hook so a rebound address is refused on the socket.
	// Classification failures refuse the run outright; never fall back to a
	// public class when the target could not be classified.
	class, err := approvedRunDialClass(runCfg.TargetURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  ✗ Run refused: %v\n", err)
		bridge.RunFailed(err)
		markInactive(runMu, runActive)
		return
	}
	control := authz.DialControl(class)
	eng, err := engine.NewWithControl(sc, control)
	if err != nil {
		fmt.Printf("  ✗ Engine setup failed: %v\n", err)
		bridge.RunFailed(err)
		markInactive(runMu, runActive)
		return
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runMu.Lock()
	// Cancel any previous run context before replacing it.
	if *runCancel != nil {
		(*runCancel)()
	}
	*runCancel = cancel
	runMu.Unlock()

	fmt.Printf("  ▶ Run started: %s (%d users, %ds, profile=%s, rps=%d)\n",
		runCfg.TargetURL, runCfg.Users, runCfg.DurationSeconds, sc.Profile.Type, sc.Profile.RPS)

	// Poll the engine's live telemetry and push snapshots to the bridge.
	stopStream := make(chan struct{})
	streamDone := make(chan struct{})
	go streamTelemetry(bridge, eng, selfMetrics, stopStream, streamDone)

	// Drive the real engine in the background.
	go func() {
		opts := engine.RunOptions{Quiet: true, Out: io.Discard}
		if sc.Profile.StopOnCrash {
			opts.StageObserver = func(m engine.StageMeasurement) bool {
				crash := m.ErrorRatePct > report.CrashErrorPct || m.P99MS > report.CrashP99MS
				return !crash
			}
		}
		if coll := bridge.AttachEngineSink(); coll != nil {
			opts.Samples = coll
		}
		tel, runErr := eng.Run(runCtx, opts)
		cancel() // release context resources
		close(stopStream)
		<-streamDone

		runMu.Lock()
		*runCancel = nil
		runMu.Unlock()

		if runErr != nil {
			fmt.Printf("  ✗ Run failed: %v\n", runErr)
			bridge.RunFailed(runErr)
			markInactive(runMu, runActive)
			return
		}

		// Final snapshot with the completed telemetry, then finish the run.
		bridge.PushSnapshot(bridge.SnapshotFromTelemetry(tel))
		// Build the full report once so the history entry carries the
		// staircase stages, not just the single-point forecast.
		if rep := report.Build(tel, sc); rep.BreakingPoint != nil {
			bridge.SetFinalBreakingPoint(rep.BreakingPoint)
		}
		if bridge.IsStopped() {
			fmt.Printf("  ⏹ Run stopped — %d requests\n", tel.TotalRequests())
		} else {
			fmt.Printf("  ✅ Run completed — %d requests\n", tel.TotalRequests())
		}
		bridge.RunComplete()
		markInactive(runMu, runActive)
	}()
}

func stopRun(bridge *dashboard.EngineBridge, runMu *sync.Mutex, runCancel *context.CancelFunc) {
	runMu.Lock()
	c := *runCancel
	runMu.Unlock()
	if c != nil {
		c()
	}
	bridge.StopRun()
	fmt.Println("  ⏹ Stop requested")
}

func markInactive(runMu *sync.Mutex, runActive *bool) {
	runMu.Lock()
	*runActive = false
	runMu.Unlock()
}

// streamTelemetry polls the engine's live Telemetry and pushes snapshots to the
// bridge until stop is closed. It also mirrors the run totals into selfMetrics
// so the dashboard's own /metrics endpoint reflects the active run without
// paying one atomic add per request: whole deltas are added per tick, and the
// tick's average latency is recorded once (the resulting histogram stays
// truthful for the distribution's average and total, while its sample count is
// per-tick rather than per-request).
func streamTelemetry(bridge *dashboard.EngineBridge, eng *engine.Engine, selfMetrics *prom.Metrics, stop <-chan struct{}, done chan<- struct{}) {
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
			if tel := eng.Telemetry(); tel != nil {
				bridge.PushSnapshot(bridge.SnapshotFromTelemetry(tel))
				if selfMetrics != nil {
					snap := tel.Overall.Latency.Snapshot() // #nosec G115 -- latency/duration values are bounded in practice
					if d := snap.Count - lastCount; d > 0 {
						// d > 0 is guaranteed by the branch condition, so the
						// division below is safe.
						selfMetrics.IncRequestsN(d)
						avg := (snap.Sum - lastSum) / d
						if avg > ^uint64(0)>>1 {
							avg = ^uint64(0) >> 1
						}
						selfMetrics.ObserveLatency(time.Duration(int64(avg))) // #nosec G115 -- average latency ns capped to int64 range
					}
					if d := tel.TotalErrors() - lastErr; d > 0 {
						selfMetrics.IncErrorsN(d)
					}
					lastCount, lastErr, lastSum = snap.Count, tel.TotalErrors(), snap.Sum
				}
			}
		}
	}
}

// scenarioFromConfig builds a validated config.Scenario from the dashboard's
// RunConfig (target, method, users, duration, rate limit, profile, headers,
// body, and TLS fingerprint when present).
func scenarioFromConfig(cfg *dashboard.RunConfig) (*config.Scenario, error) {
	if cfg.TargetURL == "" {
		return nil, fmt.Errorf("target_url is required")
	}
	profileType := cfg.Profile
	if profileType == "" {
		profileType = config.ProfileSteady
	}
	users := cfg.Users
	if users <= 0 {
		users = 10
	}
	duration := cfg.DurationSeconds
	if duration <= 0 {
		duration = 30
	}
	method := cfg.Method
	if method == "" {
		method = "GET"
	}
	keepAlive := true

	steps := cfg.Steps
	stopOnCrash := false
	if cfg.FindLimit {
		profileType = config.ProfileStep
		stages := cfg.Stages
		if stages < 1 {
			stages = 8
		}
		steps = config.FindLimitSteps(users, stages)
		stopOnCrash = true
	}
	stepType := ""
	switch strings.ToLower(strings.TrimSpace(cfg.Protocol)) {
	case "", "http":
	case "http3":
		stepType = "http3"
	default:
		return nil, fmt.Errorf("unsupported protocol %q (use http or http3)", cfg.Protocol)
	}
	profile := config.Profile{
		Type:               profileType,
		Users:              users,
		Duration:           duration,
		Steps:              steps,
		StepDuration:       cfg.StepDuration,
		StopOnCrash:        stopOnCrash,
		RPS:                cfg.RateLimit,
		KeepAlive:          &keepAlive,
		TLSFingerprint:     cfg.TLSFingerprint,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	// For constant-rps the rate limit acts as the target; Normalize requires
	// target_rps > 0 for that profile.
	if profileType == config.ProfileConstantRPS && cfg.RateLimit > 0 {
		profile.TargetRPS = cfg.RateLimit
	}

	sc := &config.Scenario{
		Name:    "dashboard-run",
		Profile: profile,
		Steps: []config.Step{
			{
				Name:    "request",
				Type:    stepType,
				Method:  method,
				URL:     cfg.TargetURL,
				Headers: cfg.Headers,
				Body:    cfg.Body,
			},
		},
	}
	if err := sc.Normalize(); err != nil {
		return nil, err
	}
	return sc, nil
}

// applyFindLimitPlan expands a find-limit request into the staircase that will
// actually run, and keeps DurationSeconds equal to stages x stage length. A
// staircase's length is the plan, not the duration field, and with find_limit
// the plan is generated here too: the progress bar must count the stages that
// will run, not whatever was left in the steps field.
func applyFindLimitPlan(c *dashboard.RunConfig) {
	if c.FindLimit {
		u := c.Users
		if u <= 0 {
			u = 10
		}
		stages := c.Stages
		if stages < 1 {
			stages = 8
		}
		c.Profile = stepProfileName
		c.Steps = config.FindLimitSteps(u, stages)
	}
	if c.Profile == stepProfileName && len(c.Steps) > 0 {
		stageLen := c.StepDuration
		if stageLen <= 0 {
			stageLen = 10
		}
		c.DurationSeconds = len(c.Steps) * stageLen
	}
}

// runConfigFromMap rebuilds a RunConfig from the JSON object the dashboard
// handler hands to the bridge. Every field the browser can set must be copied
// here: a field that is decoded but dropped silently reverts to its default
// (find_limit once did, which turned a capacity scan into a plain staircase).
func runConfigFromMap(m map[string]interface{}) *dashboard.RunConfig {
	c := &dashboard.RunConfig{}
	c.TargetURL = getString(m, "target_url", "http://localhost:8080/health")
	c.Users = getInt(m, "users", 10)
	c.DurationSeconds = getInt(m, "duration_seconds", 10)
	c.Method = getString(m, "method", "GET")
	c.RateLimit = getInt(m, "rate_limit", 0)
	c.Profile = getString(m, "profile", "")
	c.StepDuration = getInt(m, "step_duration", 10)
	c.FindLimit = getBool(m, "find_limit", false)
	c.Stages = getInt(m, "stages", 8)
	if rawSteps, ok := m["steps"].([]interface{}); ok {
		for _, v := range rawSteps {
			if n, ok := v.(float64); ok && n >= 1 {
				c.Steps = append(c.Steps, int(n))
			}
		}
	}
	c.TLSFingerprint = getString(m, "tls_fingerprint", "")
	c.Protocol = getString(m, "protocol", "")
	c.InsecureSkipVerify = getBool(m, "insecure_skip_verify", false)
	c.Body = getString(m, "body", "")
	c.Headers = getStringMap(m, "headers")
	return c
}

func getString(m map[string]interface{}, key, def string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

func getInt(m map[string]interface{}, key string, def int) int {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok {
			return int(f)
		}
	}
	return def
}

func getBool(m map[string]interface{}, key string, def bool) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

func getStringMap(m map[string]interface{}, key string) map[string]string {
	if v, ok := m[key].(map[string]interface{}); ok {
		out := make(map[string]string, len(v))
		for k, val := range v {
			switch t := val.(type) {
			case string:
				out[k] = t
			case float64:
				out[k] = strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				out[k] = strconv.FormatBool(t)
			default:
				out[k] = fmt.Sprintf("%v", val)
			}
		}
		return out
	}
	return nil
}
