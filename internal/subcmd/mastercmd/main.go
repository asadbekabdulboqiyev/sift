package mastercmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/dist/coordinator"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
	"github.com/asadbekabdulboqiyev/sift/internal/gate"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/health"
	"github.com/asadbekabdulboqiyev/sift/internal/latchsync"
	prom "github.com/asadbekabdulboqiyev/sift/internal/metrics/exporter"
	"github.com/asadbekabdulboqiyev/sift/internal/opsserver"
	"github.com/asadbekabdulboqiyev/sift/internal/probe"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/storage"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

var (
	listenAddr          *string
	workerAddrs         *string
	waitWorkers         *int
	waitTimeout         *int
	configPath          *string
	url                 *string
	users               *int
	duration            *int
	profile             *string
	name                *string
	regressPct          *float64
	comparePath         *string
	expectP99           *float64
	expectErr           *float64
	expectRPS           *float64
	token               *string
	runTimeout          *int
	quiet               *bool
	tlsFP               *string
	tlsCert             *string
	tlsKey              *string
	tlsCA               *string
	tlsSkip             *bool
	tlsRequire          *bool
	httpAddr            *string
	requireAtt          *bool
	allowPartial        *bool
	authzTicket         *string
	allowPrivM          *bool
	policyPathM         *string
	authorizedK         *string
	allowPrivateWorkers *bool
	enterpriseDSN       *string
)

// bindFlags registers the master flags on fs. It runs once per invocation so the
// embedded `Sift master` never touches the process-wide flag set, and repeated runs
// in one process (tests) always start from fresh values.
func bindFlags(fs *flag.FlagSet) {
	listenAddr = fs.String("listen", ":50051", "Master listen address (for worker registration)")
	workerAddrs = fs.String("workers", "", "Comma-separated worker addresses (static fleet)")
	waitWorkers = fs.Int("wait-workers", 0, "Auto-discovery: wait for N self-registering workers")
	waitTimeout = fs.Int("wait-timeout", 30, "Auto-discovery registration timeout (seconds)")
	configPath = fs.String("config", "", "Scenario file")
	url = fs.String("url", "", "Target URL (quick mode)")
	users = fs.Int("users", 100, "Virtual users")
	duration = fs.Int("duration", 30, "Duration seconds")
	profile = fs.String("profile", "steady", "Load profile")
	name = fs.String("name", "distributed-run", "Run name")
	regressPct = fs.Float64("regress-pct", 20, "Regression threshold %")
	comparePath = fs.String("compare", "", "Baseline report for comparison")
	// Kept registered for CLI compatibility (documented in DISTRIBUTED.md);
	// the value is intentionally not read.
	_ = fs.Bool("timeline", false, "Export CSV timeline")
	expectP99 = fs.Float64("expect-p99-ms", 0, "SLA: max p99 latency")
	expectErr = fs.Float64("expect-error-rate", 0, "SLA: max error rate %")
	expectRPS = fs.Float64("expect-min-rps", 0, "SLA: min throughput")
	token = fs.String("token", "", "Shared control-plane token (empty = disabled; fallback: SIFT_MASTER_TOKEN env)")
	runTimeout = fs.Int("run-timeout", 0, "Overall run deadline in seconds (0 = duration + 60s)")
	quiet = fs.Bool("quiet", false, "Suppress live progress output")
	tlsFP = fs.String("tls-fingerprint", "", "TLS ClientHello fingerprint workers should present (chrome, firefox, ...)")
	tlsCert = fs.String("tls-cert", "", "TLS server certificate (serve control-plane gRPC over TLS; pair with -tls-key)")
	tlsKey = fs.String("tls-key", "", "TLS server private key (pair with -tls-cert)")
	tlsCA = fs.String("tls-ca", "", "CA bundle used to verify workers the master dials (static fleet)")
	tlsSkip = fs.Bool("tls-skip-verify", false, "Disable peer verification when dialing workers (self-signed demo fleets only)")
	tlsRequire = fs.Bool("tls-require", false, "require TLS for outgoing fleet dials (fails if no CA or skip-verify)")
	httpAddr = fs.String("http-addr", "0.0.0.0:9090", "HTTP health/metrics listen address (/healthz /readyz /metrics); empty disables")
	requireAtt = fs.Bool("require-attestation", false, "Discard worker telemetry that is not signed by the pinned key of its worker id (fail closed)")
	allowPartial = fs.Bool("allow-partial", false, "Exit 0 even when some workers failed or no final report was produced (partial results are expected and reviewed by hand)")
	authzTicket = fs.String("authorized", "", "authorization ticket id granted by an approver (required for non-public targets)")
	allowPrivM = fs.Bool("allow-private", false, "allow RFC1918/private (and loopback) targets without an explicit authorization entry")
	policyPathM = fs.String("policy", "", "authorization policy file (default: Sift home policy)")
	authorizedK = fs.String("authorized-keys", "", "Comma-separated worker_id=hex Ed25519 public keys to pin (implies -require-attestation)")
	// Default-off behavior change: self-registration from loopback/RFC1918 is
	// refused unless an operator opts in. Static --workers dials are unaffected.
	allowPrivateWorkers = fs.Bool("allow-private-workers", false, "Allow self-registering workers on loopback/private (RFC1918) addresses; default refuses them so an unauthenticated Register cannot make the master dial internal hosts (static --workers dials are unaffected)")
	enterpriseDSN = fs.String("enterprise-dsn", os.Getenv("SIFT_DATABASE_URL"), "PostgreSQL DSN for enterprise HA state (shared emergency latch; default $SIFT_DATABASE_URL; empty disables)")
}

// masterFS holds the package-level defaults so helpers that read a flag
// value work before Run is ever called.
var masterFS = flag.NewFlagSet("Sift-master", flag.ContinueOnError)

func init() { bindFlags(masterFS) }

// masterToken resolves the effective shared control-plane token. An explicit
// -token flag always wins; otherwise SIFT_MASTER_TOKEN is used so operators can
// supply the secret through a 0600 env file without putting it in process argv.
// Deliberately resolved AFTER flag parsing (not as a flag default) so `-h`
// never prints the secret as a default value.
func masterToken() string {
	if *token != "" {
		return *token
	}
	return os.Getenv("SIFT_MASTER_TOKEN")
}

// Run executes the master CLI with args being the command line after the
// command name. The standalone sift-master binary and `Sift master` share it.
func Run(args []string) {
	// The container HEALTHCHECK / Kubernetes exec probe invokes this binary as
	// `Sift-master healthcheck -addr <url>`. Handle it before any flag
	// parsing so the probe never needs a shell (distroless images ship none).
	if len(args) > 0 && args[0] == "healthcheck" {
		exitProcess(probe.Run(args[1:], "http://127.0.0.1:9090/healthz"))
	}
	// `--version` is how the image build proves the binary it is about to ship
	// is not a dev build; without it Dockerfile.master logs "Unknown flag".
	if len(args) > 0 && isVersionArg(args[0]) {
		fmt.Printf("Sift-master v%s\n", version.Full())
		return
	}

	// Friendly flag errors + consistent help (exit 2 on usage errors).
	fs := flag.NewFlagSet("Sift-master", flag.ContinueOnError)
	bindFlags(fs)
	fs.SetOutput(io.Discard)
	masterHelp := func() {
		cliux.BoxHelp(os.Stderr,
			"Sift master — distributed load-test coordinator",
			[]string{
				"Sift master --url https://api.example.com --users 1000 --duration 60",
				"Sift master --workers host1:50052,host2:50052 --url https://api.example.com --users 1000",
				"Sift master --config scenario.yaml --workers host1:50052",
			},
			[]string{
				"# Static fleet",
				"Sift master --workers host1:50052,host2:50052 --url https://api.example.com --users 1000",
				"",
				"# Auto-discovery (wait for 2 workers to self-register)",
				"Sift master --url https://api.example.com --wait-workers 2 --wait-timeout 30",
				"",
				"# YAML scenario with SLA gate",
				"Sift master --config scenario.yaml --workers host1:50052 --expect-p99-ms 200",
			},
			fs)
	}
	cliux.Parse(fs, args, masterHelp, cliux.Options{
		Command: "master",
		FlagSet: fs,
		Examples: []string{
			"Sift master --workers host1:50052,host2:50052 --url https://api.example.com --users 1000",
		},
	})
	coordinator.Version = version.Version

	if *configPath == "" && *url == "" {
		fatal("Either --config or --url is required")
	}

	var workerList []string
	if *workerAddrs != "" {
		for _, w := range splitAndTrim(*workerAddrs) {
			if w != "" {
				workerList = append(workerList, w)
			}
		}
	}
	if len(workerList) == 0 && *waitWorkers <= 0 {
		fatal("Pass --workers (static) or --wait-workers N (auto-discovery)")
	}

	var scenario *config.Scenario
	if *configPath != "" {
		sc, err := config.Load(*configPath)
		if err != nil {
			fatal(err)
		}
		scenario = sc
	} else {
		sc, err := quickScenario(*name, *url, *users, *duration, *profile)
		if err != nil {
			fatal(err)
		}
		scenario = sc
	}
	if *tlsFP != "" {
		if !fingerprint.Profile(*tlsFP).Valid() {
			fatalf("unknown -tls-fingerprint %q (valid values: %s)", *tlsFP, strings.Join(fingerprint.Names(), ", "))
		}
		scenario.Profile.TLSFingerprint = *tlsFP
	}

	// Authorization preflight, exactly like the CLI run path: classify
	// every scenario target, apply the local policy (metadata always
	// closed), and write the audit record before anything is dispatched.
	// Workers re-check independently — this gate fails fast and leaves
	// the trail; theirs is the authoritative backstop.
	gate.Enforce(authz.OpLoadTest, coordinator.ScenarioTargets(scenario), os.Args, gate.Config{
		PolicyPath:   *policyPathM,
		AllowPrivate: *allowPrivM,
		Authorized:   *authzTicket,
	}, gate.Hooks{Exit: exitProcess, Fatal: func(err error) { fatal(err) }, Version: version.Version})

	sla := scenario.SLA
	if sla == nil {
		sla = &config.SLA{}
	}
	if *expectP99 > 0 {
		sla.MaxP99Ms = *expectP99
	}
	if *expectErr > 0 {
		sla.MaxErrorRatePct = *expectErr
	}
	if *expectRPS > 0 {
		sla.MinRPS = *expectRPS
	}
	if !slaEmpty(sla) {
		scenario.SLA = sla
	}

	timeout := time.Duration(*runTimeout) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(scenario.Profile.Duration)*time.Second + 60*time.Second
	}

	// Optional TLS for the control plane. This master serves workers that
	// self-register (or CLI clients) over TLS when -tls-cert/-tls-key are set,
	// and dials static workers over TLS when -tls-ca/-tls-skip-verify are set.
	// Plaintext remains the default for trusted networks.
	tlsOpts := coordinator.TLSOptions{
		CertFile:           *tlsCert,
		KeyFile:            *tlsKey,
		CAFile:             *tlsCA,
		InsecureSkipVerify: *tlsSkip,
		RequireTLS:         *tlsRequire,
	}
	serverCreds, err := tlsOpts.ServerCreds()
	if err != nil {
		fatal(err)
	}
	clientCreds, err := tlsOpts.ClientCreds()
	if err != nil {
		fatal(err)
	}
	if tlsOpts.Enabled() && clientCreds == nil {
		log.Printf("WARNING: -tls-cert/-tls-key enable incoming TLS only; outbound dials to static workers stay plaintext unless -tls-ca or -tls-skip-verify is passed")
	}

	pins, err := parseAuthorizedKeys(*authorizedK)
	if err != nil {
		fatal(err)
	}
	if len(pins) > 0 {
		log.Printf("Pinned %d worker key(s); telemetry attestation is required (unsigned telemetry is rejected)", len(pins))
	}

	master := coordinator.NewMaster(coordinator.MasterConfig{
		Scenario:        scenario,
		Workers:         workerList,
		ListenAddr:      *listenAddr,
		Token:           masterToken(),
		RunTimeout:      timeout,
		AutoWorkers:     *waitWorkers,
		RegisterTimeout: time.Duration(*waitTimeout) * time.Second,
		ClientCreds:     clientCreds,
		// Worker attestation: pinning a key implies that signed telemetry is
		// mandatory for the whole fleet (see MasterConfig).
		AuthorizedWorkers:        pins,
		RequireWorkerAttestation: *requireAtt,
		AllowPrivateWorkers:      *allowPrivateWorkers,
	})
	defer master.Close()

	lis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fatalf("Failed to listen: %v", err)
	}
	serverOpts := coordinator.ServerOptions(masterToken())
	if serverCreds != nil {
		serverOpts = append(serverOpts, grpc.Creds(serverCreds))
		log.Printf("Master gRPC serving with TLS (cert=%s)", *tlsCert)
	}
	grpcServer := grpc.NewServer(serverOpts...)
	distproto.RegisterMasterWorkerServer(grpcServer, master)
	var serving atomic.Bool
	go func() {
		log.Printf("Master gRPC listening on %s", lis.Addr())
		serving.Store(true)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("Master server error: %v", err)
		}
	}()

	// Operations endpoints for orchestrators: /healthz, /readyz, /metrics.
	// Starts on its own port so probes never share the control-plane listener.
	var opsSrv *opsserver.Server
	if *httpAddr != "" {
		checker := health.NewChecker()
		checker.Register("grpc-serving", func(context.Context) error {
			if !serving.Load() {
				return errors.New("gRPC server not serving yet")
			}
			return nil
		})
		ops := prom.NewMetrics()
		opsSrv = opsserver.New(opsserver.Options{
			Addr:      *httpAddr,
			Readiness: checker,
			Metrics:   ops.Handler(),
		})
		if err := opsSrv.Start(); err != nil {
			log.Printf("WARNING: ops server on %s disabled: %v", *httpAddr, err)
			opsSrv = nil
		} else {
			log.Printf("Master ops server listening on %s (/healthz /readyz /metrics)", opsSrv.Addr())
		}
	}
	defer func() {
		if opsSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = opsSrv.Shutdown(ctx)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Control-plane dials consult the emergency latch and the air-gap rule.
	authz.SetDialGuard(guard.DialGuard)
	// Enterprise HA: obey the shared emergency latch, so an operator stop on
	// another replica (dashboard or master) stops this one too. Only the
	// poller touches the database; dials read the in-memory atomic.
	if dsn := strings.TrimSpace(*enterpriseDSN); dsn != "" {
		pgStore, err := storage.OpenPostgres(ctx, storage.PostgresConfig{DSN: dsn})
		if err != nil {
			fatalf("Enterprise storage: %v", err)
		}
		defer pgStore.Close()
		stopLatch := latchsync.Install(ctx, pgStore, time.Second)
		defer stopLatch()
		log.Printf("Enterprise HA: shared emergency latch enabled")
	}

	addrs := workerList
	if len(addrs) == 0 {
		log.Printf("Waiting for %d self-registering workers (timeout %ds)...", *waitWorkers, *waitTimeout)
		addrs, err = master.ResolveWorkers(ctx)
		if err != nil {
			fatalf("Worker discovery failed: %v", err)
		}
	}

	connected, err := master.Connect(ctx, addrs)
	if err != nil {
		fatalf("Failed to connect to workers: %v", err)
	}

	runID := fmt.Sprintf("run-%d", time.Now().UnixMilli())
	log.Printf("Starting distributed run %s on %d workers", runID, len(connected))

	if err := master.StartRun(ctx, runID); err != nil {
		fatalf("Run failed: %v", err)
	}

	stopProgress := make(chan struct{})
	var progressWG sync.WaitGroup
	if !*quiet {
		progressWG.Add(1)
		go func() {
			defer progressWG.Done()
			printLiveProgress(master, stopProgress)
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case <-master.Done():
		log.Println("Run completed")
	case sig := <-sigCh:
		log.Printf("Received signal %v, stopping gracefully...", sig)
		master.StopRun(runID, true)
		select {
		case <-master.Done():
		case <-time.After(15 * time.Second):
			log.Println("Timeout waiting for graceful stop; finalizing partial results")
		}
	}

	close(stopProgress)
	progressWG.Wait()

	failed := master.FailedWorkers()
	if len(failed) > 0 {
		log.Printf("WARNING: %d worker(s) failed or disconnected: %v", len(failed), failed)
	}

	finalReport := master.FinalReport()
	if finalReport != nil {
		printSummary(finalReport)
		saveReports(finalReport, *name)

		if *comparePath != "" {
			compareReports(finalReport, *comparePath, *regressPct)
		}

		if scenario.SLA != nil && !slaEmpty(scenario.SLA) {
			passed := evaluateSLA(finalReport, scenario.SLA)
			if !passed {
				grpcServer.GracefulStop()
				fatal("SLA GATE FAILED")
			}
			log.Println("SLA GATE PASSED")
		}
	} else {
		log.Println("No final report produced (no worker reported results)")
	}

	// A fleet where workers failed is not a successful run, even when a
	// merged (possibly synthesized-partial) report exists: CI consumers
	// gating on exit code must see the failure unless they explicitly
	// opted into partial results with -allow-partial.
	if !*allowPartial && (len(failed) > 0 || finalReport == nil) {
		grpcServer.GracefulStop()
		fatalf("run incomplete: %d worker(s) failed and final report present=%v (pass -allow-partial to accept partial results)", len(failed), finalReport != nil)
	}

	grpcServer.GracefulStop()
	log.Println("Master shutdown complete")
}

// printLiveProgress renders a single updating status line from the aggregate
// live telemetry until stop is closed.
func printLiveProgress(master *coordinator.Master, stop <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			fmt.Print("\r\x1b[K")
			return
		case <-ticker.C:
			agg := master.Aggregator().Snapshot()
			if agg.Workers == 0 {
				continue
			}
			fmt.Printf("\r\x1b[K  workers=%d req=%s err=%s (%.2f%%) rps=%s p95=%s",
				agg.Workers,
				formatCount(uint64(max64(agg.TotalRequests, 0))), // #nosec G115 -- counters are expected to remain within int64 range
				formatCount(uint64(max64(agg.TotalErrors, 0))),   // #nosec G115 -- counters are expected to remain within int64 range
				errorRate(agg.TotalRequests, agg.TotalErrors),
				formatRPS(agg.RPS),
				agg.P95,
			)
		}
	}
}

func errorRate(total, errors int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(errors) / float64(total) * 100
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func splitAndTrim(s string) []string {
	var out []string
	for _, part := range splitComma(s) {
		if trimmed := trimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitComma(s string) []string {
	out := []string{}
	current := ""
	for _, r := range s {
		if r == ',' {
			out = append(out, current)
			current = ""
		} else {
			current += string(r)
		}
	}
	out = append(out, current)
	return out
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	if start >= end {
		return ""
	}
	return s[start:end]
}

func quickScenario(name, url string, users, duration int, profile string) (*config.Scenario, error) {
	sc := &config.Scenario{
		Name: name,
		Profile: config.Profile{
			Type:     profile,
			Users:    users,
			Duration: duration,
			Timeout:  5,
		},
		Steps: []config.Step{
			{Name: "request", Method: "GET", URL: url},
		},
	}
	return sc, sc.Normalize()
}

func printSummary(r *report.Report) {
	fmt.Printf("\n%s\n", "═══════════════════════════════════════════════════════════════")
	fmt.Printf("  DISTRIBUTED RUN COMPLETE: %s\n", r.Name)
	fmt.Printf("%s\n", "═══════════════════════════════════════════════════════════════")
	fmt.Printf("  Requests: %s | Errors: %s (%.2f%%) | RPS: %s\n",
		formatCount(r.TotalRequests), formatCount(r.TotalErrors), r.ErrorRatePct, formatRPS(r.RPS))
	fmt.Printf("  Latency: avg=%s p50=%s p95=%s p99=%s max=%s\n",
		r.Overall.Avg, r.Overall.P50, r.Overall.P95, r.Overall.P99, r.Overall.Max)
	fmt.Printf("%s\n", "═══════════════════════════════════════════════════════════════")
}

func formatCount(n uint64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func formatRPS(rps float64) string {
	if rps >= 1_000 {
		return fmt.Sprintf("%.1fK", rps/1_000)
	}
	return fmt.Sprintf("%.0f", rps)
}

func saveReports(r *report.Report, name string) {
	dir := "./reports"
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("Failed to create reports dir: %v", err)
		return
	}
	jsonPath, err := r.SaveJSON(dir)
	if err != nil {
		fatalf("Failed to save JSON report: %v", err)
	}
	txtPath, err := r.SaveTXT(dir)
	if err != nil {
		fatalf("Failed to save TXT report: %v", err)
	}
	fmt.Printf("\nReports written:\n  %s\n  %s\n", jsonPath, txtPath)
}

func compareReports(current *report.Report, baselinePath string, regressPct float64) {
	baseline, err := report.LoadReport(baselinePath)
	if err != nil {
		log.Printf("Failed to load baseline: %v", err)
		return
	}
	result := report.Compare(current, baseline)
	fmt.Print(result.Render())
	if result.Regression && result.RegressionPct > regressPct {
		fmt.Printf("  REGRESSION DETECTED (threshold %.0f%%)\n", regressPct)
	}
}

func evaluateSLA(r *report.Report, sla *config.SLA) bool {
	if sla == nil || slaEmpty(sla) {
		return true
	}
	results := report.EvaluateSLA(r, sla)
	passed := true
	for _, res := range results {
		status := "PASS"
		if !res.Pass {
			status = "FAIL"
			passed = false
		}
		fmt.Printf("  %s  %-14s target %-12s actual %s\n", status, res.Metric, res.Target, res.Actual)
	}
	return passed
}

func slaEmpty(sla *config.SLA) bool {
	// Delegate to the shared helper: a local `<= 0` copy used to treat NaN as
	// "not empty" and negative budgets as "empty", silently dropping the gate.
	return sla.Empty()
}

// parseAuthorizedKeys turns the -authorized-keys value ("id=hex,id2=hex2") into
// the coordinator's pin map. The public key is validated here so a typo aborts
// startup instead of silently leaving the fleet unable to attest.
func parseAuthorizedKeys(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	pins := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		id, hexKey, ok := strings.Cut(entry, "=")
		id = strings.TrimSpace(id)
		hexKey = strings.TrimSpace(hexKey)
		if !ok || id == "" || hexKey == "" {
			return nil, fmt.Errorf("invalid -authorized-keys entry %q: want worker_id=hex-public-key", entry)
		}
		if _, err := attest.ParsePublicKeyHex(hexKey); err != nil {
			return nil, fmt.Errorf("invalid -authorized-keys entry %q: %w", entry, err)
		}
		if _, dup := pins[id]; dup {
			return nil, fmt.Errorf("invalid -authorized-keys: worker id %q pinned twice", id)
		}
		pins[id] = strings.ToLower(hexKey)
	}
	return pins, nil
}

// isVersionArg reports whether the first CLI argument asks for the version.
// Dockerfile.master runs `--version` to prove the shipped binary is not a dev
// build, and the flag package would otherwise reject it as unknown.
func isVersionArg(arg string) bool {
	switch arg {
	case "version", "--version", "-version", "-v":
		return true
	}
	return false
}
