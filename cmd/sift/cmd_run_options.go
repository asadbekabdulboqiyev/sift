package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/openapiimport"

	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
	"github.com/asadbekabdulboqiyev/sift/internal/secrets"
)

// runOptions is the parsed CLI surface of `Sift run`. It is built by
// parseRunOptions and then read-only for the rest of the command, so the
// authorization decision and the engine see exactly the same values.
type runOptions struct {
	fs *flag.FlagSet

	configPath         string
	url                string
	method             string
	data               string
	headers            headerFlags
	name               string
	profile            string
	users              int
	duration           int
	rampUp             int
	spikeUsers         int
	spikeWarmup        int
	spikeHold          int
	wavePeriod         int
	stepsRaw           string
	steps              []int
	stepDuration       int
	stages             int
	findLimit          bool
	stopOnCrash        bool
	capacitySearch     bool
	rps                int
	arrivalRate        int
	timeout            int
	keepAlive          bool
	quiet              bool
	testDLP            bool
	reportDir          string
	showVersion        bool
	expectP99          float64
	expectAvg          float64
	expectErrRate      float64
	expectMinRPS       float64
	comparePath        string
	regressPct         float64
	timelineCSV        bool
	preWarm            bool
	preWarmConns       int
	targetRPS          int
	mode               string
	environment        string
	autoAbort5xxPct    float64
	autoAbortP99MS     int
	dashListen         string
	pprofListen        string
	tlsFP              string
	noHTTP2            bool
	http3              bool
	insecureSkipVerify bool

	// Banking transport (mTLS + OAuth2). Secrets here are never printed:
	// transportSummary() is the only renderer and it redacts them.
	mtlsCert             string
	mtlsKey              string
	mtlsP12              string
	mtlsP12Pass          string
	mtlsCA               string
	oauth2RefreshURL     string
	oauth2RefreshToken   string
	oauth2ClientID       string
	coordOmission        bool
	emitBundle           string
	bundleKey            string
	pqc                  bool
	bundleWorker         string
	resourceEvidenceFile string
	xrayDeep             bool
	ebpfObject           string
	yes                  bool
	acceptTerms          bool
	authzOpts            gateOptions

	dashAuthTokens    stringListFlags
	dashAuthAPIKeys   stringListFlags
	dashAuthOrigins   stringListFlags
	dashAuthRateLimit float64
	dashAuthBurst     int
	dashAuthProxy     bool
	dashAuthInsecure  bool
	dashMode          string

	otelEnabled  bool
	otelEndpoint string
	otelSample   float64

	openapiSpec string

	scenario *config.Scenario
}

// newRunFlagSet registers every `Sift run` flag. Help strings are unchanged:
// printRunHelp renders this same FlagSet.
func newRunFlagSet(o *runOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // suppress raw Go flag noise; we render our own
	fs.Usage = func() {}     // usage dumps are handled explicitly below
	fs.StringVar(&o.configPath, "config", "", "YAML/JSON scenario file")
	fs.StringVar(&o.configPath, "c", "", "shorthand for --config")
	fs.StringVar(&o.openapiSpec, "openapi", "", "OpenAPI 3.x/Swagger spec (json/yaml) to auto-generate scenario")
	fs.StringVar(&o.url, "url", "", "target URL (quick mode)")
	fs.StringVar(&o.method, "method", "GET", "HTTP method (quick mode)")
	fs.StringVar(&o.data, "data", "", "request body (quick mode)")
	fs.Var(o.headers, "header", "request header in Key=Value form (repeatable)")
	fs.StringVar(&o.name, "name", "quick-test", "report/test name")
	fs.StringVar(&o.profile, "profile", "steady", "load profile: steady, soak, linear-ramp, spike, wave, constant-rps, burst, step")
	fs.StringVar(&o.stepsRaw, "steps", "", "staircase user counts, comma-separated (e.g. 5,10,20,40); implies --profile step")
	fs.IntVar(&o.stepDuration, "step-duration", 10, "seconds to hold each staircase stage")
	fs.BoolVar(&o.findLimit, "find-limit", false, "double the users from --users until the site breaks; implies --profile step and stops after the first crashing stage")
	fs.IntVar(&o.stages, "stages", 8, "number of doubling stages for --find-limit")
	fs.BoolVar(&o.stopOnCrash, "stop-on-crash", false, "with --profile step: stop after the first stage that crosses a crash threshold")
	fs.BoolVar(&o.capacitySearch, "capacity-search", false, "with --profile step --stop-on-crash: converge on the exact breaking threshold with AIMD+binary search (within ±2%%)")
	fs.IntVar(&o.users, "users", 10, "concurrent virtual users")
	fs.IntVar(&o.duration, "duration", 30, "test duration in seconds")
	fs.IntVar(&o.rampUp, "ramp-up", 0, "ramp-up duration in seconds")
	fs.IntVar(&o.spikeUsers, "spike-users", 0, "target users for spike burst")
	fs.IntVar(&o.spikeWarmup, "spike-warmup", 5, "baseline warmup seconds before spike")
	fs.IntVar(&o.spikeHold, "spike-hold", 10, "spike burst duration in seconds")
	fs.IntVar(&o.wavePeriod, "wave-period", 0, "oscillation period in seconds (wave)")
	fs.IntVar(&o.rps, "rps", 0, "global pacing cap (requests per second)")
	fs.IntVar(&o.targetRPS, "target-rps", 0, "target requests per second (constant-rps mode)")
	fs.IntVar(&o.arrivalRate, "arrival-rate", 0, "open-loop arrival rate (requests per second): schedules arrivals independently of responses and applies coordinated-omission correction")
	fs.IntVar(&o.timeout, "timeout", 5, "per-request timeout in seconds")
	fs.BoolVar(&o.keepAlive, "keep-alive", true, "reuse TCP connections")
	fs.StringVar(&o.tlsFP, "tls-fingerprint", "", "TLS ClientHello fingerprint (chrome, firefox, safari, edge, ios, android_okhttp, randomized, golang, ...)")
	fs.BoolVar(&o.noHTTP2, "no-http2", false, "disable HTTP/2 negotiation (force HTTP/1.1)")
	fs.BoolVar(&o.http3, "http3", false, "load-test over HTTP/3 (QUIC/UDP) instead of TCP HTTP; requires an https target")
	fs.BoolVar(&o.insecureSkipVerify, "insecure-skip-verify", false, "skip TLS certificate verification (self-signed lab targets only)")
	fs.StringVar(&o.mtlsCert, "mtls-cert", "", "client certificate PEM for mutual TLS")
	fs.StringVar(&o.mtlsKey, "mtls-key", "", "client private key PEM for mutual TLS")
	fs.StringVar(&o.mtlsP12, "mtls-p12", "", "client certificate+key as a PKCS#12 bundle (instead of --mtls-cert/--mtls-key)")
	fs.StringVar(&o.mtlsP12Pass, "mtls-p12-pass", "", "PKCS#12 bundle password (never printed)")
	fs.StringVar(&o.mtlsCA, "mtls-ca", "", "CA bundle PEM used to verify the target")
	fs.StringVar(&o.oauth2RefreshURL, "oauth2-refresh-url", "", "OAuth2 token endpoint for 401 refresh")
	fs.StringVar(&o.oauth2RefreshToken, "oauth2-refresh-token", "", "OAuth2 refresh token (never printed)")
	fs.StringVar(&o.oauth2ClientID, "oauth2-client-id", "", "OAuth2 client id")
	fs.BoolVar(&o.coordOmission, "coordinated-omission", false, "apply coordinated-omission correction to paced runs (constant-rps / --rps)")
	fs.StringVar(&o.emitBundle, "emit-bundle", "", "write a verifiable vpmp/v1 evidence bundle (plus its .samples.jsonl sidecar) to this path")
	fs.StringVar(&o.bundleKey, "bundle-key", "", "Ed25519 keypair PEM that seals the bundle (generated ephemerally when omitted)")
	fs.BoolVar(&o.pqc, "pqc", false, "also seal an ss-cert/v7-pqc proof of the measured numbers (hybrid Ed25519 + ML-DSA-65 + SLH-DSA)")
	fs.StringVar(&o.bundleWorker, "bundle-worker", "", "worker identity recorded in the bundle (default: hostname, sanitised)")
	fs.StringVar(&o.resourceEvidenceFile, "resource-evidence-file", "", "optional JSON file with resource monitoring evidence (e.g. from 'sift xray report --evidence-out'); attached to report as explicit, non-fabricated evidence")
	fs.BoolVar(&o.xrayDeep, "xray-deep", false, "correlate kernel/host counters from /proc with latency during the run and add a root-cause verdict to the report (Linux; degrades with an explicit note elsewhere)")
	fs.StringVar(&o.ebpfObject, "ebpf-object", "", "prebuilt X-Ray BPF object for attributed kernel events (built on Linux by scripts/build-ebpf.sh; needs -tags ebpf and CAP_BPF); falls back to /proc when absent")
	fs.BoolVar(&o.yes, "yes", false, "Confirm you have explicit authorization to test the target (non-interactive)")
	fs.BoolVar(&o.acceptTerms, "accept-terms", false, "Alias for --yes")
	fs.StringVar(&o.authzOpts.authorized, "authorized", "", "authorization id (optional)")
	fs.BoolVar(&o.authzOpts.allowPrivate, "allow-private", false, "allow private/link-local targets explicitly")
	fs.StringVar(&o.authzOpts.policyPath, "policy", "", "authorization policy file (default ~/.Sift/authz.json)")
	fs.StringVar(&o.authzOpts.auditPath, "audit-log", "", "audit log file (default ~/.Sift/audit.jsonl)")
	fs.StringVar(&o.authzOpts.webhook, "notify-webhook", "", "webhook URL for audit notifications")
	fs.BoolVar(&o.authzOpts.airGapped, "air-gapped", false, "block all outbound egress outside loopback/private networks (or set SIFT_AIR_GAPPED=true)")
	fs.Float64Var(&o.expectP99, "expect-p99-ms", 0, "SLA: max p99 latency (ms)")
	fs.Float64Var(&o.expectAvg, "expect-avg-ms", 0, "SLA: max avg latency (ms)")
	fs.Float64Var(&o.expectErrRate, "expect-error-rate", 0, "SLA: max error rate (%%)")
	fs.Float64Var(&o.expectMinRPS, "expect-min-rps", 0, "SLA: min throughput")
	fs.BoolVar(&o.testDLP, "test-dlp", false, "inspect sampled response bodies for cardholder/PII leaks (PAN/PINFL/IBAN); on by default in banking dashboard runs")
	fs.StringVar(&o.comparePath, "compare", "", "baseline report for comparison")
	fs.Float64Var(&o.regressPct, "regress-pct", 20, "regression threshold %%")
	fs.BoolVar(&o.timelineCSV, "timeline", false, "write per-second CSV timeline")
	fs.BoolVar(&o.preWarm, "pre-warm", false, "pre-establish TCP connections before test start")
	fs.IntVar(&o.preWarmConns, "pre-warm-conns", 0, "number of pre-warmed connections (default: users count)")
	fs.BoolVar(&o.quiet, "quiet", false, "disable live progress")
	fs.StringVar(&o.reportDir, "report-dir", "./reports", "report output directory")
	fs.BoolVar(&o.showVersion, "version", false, "print version")
	fs.StringVar(&o.mode, "mode", "cli", "output mode: cli (terminal report) | dashboard (real-time web dashboard)")
	fs.StringVar(&o.environment, "environment", "", "deployment environment tag; \"production\" requires an approved quorum request (or set SIFT_ENVIRONMENT)")
	fs.Float64Var(&o.autoAbort5xxPct, "auto-abort-5xx-pct", 25, "with auto-abort enabled: trip the target circuit breaker when the 5xx rate exceeds this percentage over 5s (0 disables the rate check)")
	fs.IntVar(&o.autoAbortP99MS, "auto-abort-p99-ms", 0, "with auto-abort enabled: trip the breaker when p99 latency exceeds this many milliseconds (0 disables)")
	fs.StringVar(&o.dashListen, "listen", "127.0.0.1:8888", "dashboard listen address (with --mode dashboard)")
	fs.StringVar(&o.pprofListen, "pprof", "", "serve Go profiles (heap, goroutine, cpu) on this loopback address (host:port) while the run is active")
	fs.BoolVar(&o.otelEnabled, "otel", false, "enable OpenTelemetry tracing (or set SIFT_OTEL_ENABLED=true)")
	fs.StringVar(&o.otelEndpoint, "otel-endpoint", "", "OTLP/HTTP collector host:port (default $OTEL_EXPORTER_OTLP_ENDPOINT)")
	fs.Float64Var(&o.otelSample, "otel-sample", 0, "trace sampling ratio 0..1 (default 1)")
	addRunDashboardFlags(fs, o)
	return fs
}

// addRunDashboardFlags keeps the dashboard auth surface in one place; those
// flags feed dashboard.AuthOptions unchanged in cmdRun.
func addRunDashboardFlags(fs *flag.FlagSet, o *runOptions) {
	fs.Var(&o.dashAuthTokens, "dashboard-auth-token", "bearer token required for the dashboard control API (repeatable)")
	fs.Var(&o.dashAuthAPIKeys, "dashboard-auth-api-key", "SHA-256 hex of an accepted dashboard API key (repeatable)")
	fs.Var(&o.dashAuthOrigins, "dashboard-auth-origin", "allowed origin for state-changing requests (repeatable; CSRF)")
	fs.Float64Var(&o.dashAuthRateLimit, "dashboard-auth-rate-limit", 0, "per-client-IP request rate limit (0 = disabled)")
	fs.IntVar(&o.dashAuthBurst, "dashboard-auth-rate-burst", 0, "rate limiter bucket capacity (default 1)")
	fs.BoolVar(&o.dashAuthProxy, "dashboard-auth-trust-proxy", false, "honor X-Forwarded-For / X-Real-IP for the limiter (only behind a trusted proxy)")
	fs.BoolVar(&o.dashAuthInsecure, "dashboard-insecure", false, "acknowledge running the unauthenticated dashboard control API on a non-loopback address (demo only)")
	fs.StringVar(&o.dashMode, "dashboard-mode", "banking", "operating posture shown by the dashboard UI: banking (all institutional capabilities, default) or standalone (light single-operator view)")
}

// isFiniteFloat rejects NaN and +/-Inf. flag.Float64Var accepts all three
// spellings, and every comparison against them is false, which turns a
// threshold into a silently disabled gate.
func isFiniteFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

// validateRunFloatFlags checks every float flag before the scenario is built
// or any traffic is generated. Usage errors are reported once, with the
// offending flag named, instead of surfacing later as a green CI run.
func validateRunFloatFlags(o *runOptions) error {
	if o.users <= 0 {
		return fmt.Errorf("--users must be > 0, got %d", o.users)
	}
	if o.duration <= 0 {
		return fmt.Errorf("--duration must be > 0, got %d", o.duration)
	}
	if o.rampUp < 0 {
		return fmt.Errorf("--ramp-up must be >= 0, got %d", o.rampUp)
	}
	if o.rps < 0 || o.targetRPS < 0 || o.arrivalRate < 0 {
		return fmt.Errorf("rate values must be >= 0")
	}
	if !isFiniteFloat(o.regressPct) || o.regressPct <= 0 {
		return fmt.Errorf("--regress-pct must be a finite number greater than 0, got %v", o.regressPct)
	}
	for _, f := range []struct {
		name string
		v    float64
	}{
		{"--expect-p99-ms", o.expectP99},
		{"--expect-avg-ms", o.expectAvg},
		{"--expect-error-rate", o.expectErrRate},
		{"--expect-min-rps", o.expectMinRPS},
	} {
		if !isFiniteFloat(f.v) || f.v < 0 {
			return fmt.Errorf("%s must be a finite non-negative number, got %v", f.name, f.v)
		}
	}
	return nil
}

// parseRunOptions parses flags, resolves a scenario and applies the CLI
// overrides. It returns before scenario work when --version was requested.
func parseRunOptions() *runOptions {
	o := &runOptions{headers: headerFlags{}}
	fs := newRunFlagSet(o)
	o.fs = fs

	// Parse args: os.Args = ["run", "--url", ...] after slicing in main.go.
	// Friendly flag errors, consistent help, exit 2 on usage errors.
	cliux.Parse(fs, os.Args[1:], func() { printRunHelp(fs) }, cliux.Options{
		Command: "run",
		FlagSet: fs,
		Examples: []string{
			"Sift run --url https://api.example.com --users 10 --duration 10",
		},
	})

	if o.showVersion {
		fmt.Printf("Sift v%s\n", buildVersion)
		return o
	}
	if o.environment == "" {
		o.environment = os.Getenv("SIFT_ENVIRONMENT")
	}

	// Reject non-finite thresholds before scenario loading, authorization or
	// traffic: a NaN/Inf gate would otherwise report a green run in CI.
	if err := validateRunFloatFlags(o); err != nil {
		fatal(err)
	}

	o.scenario = buildRunScenario(o)
	o.normalizeMode()
	return o
}

// buildRunScenario loads or constructs the scenario and applies every CLI
// override that changes it (TLS fingerprint, coordinated omission, SLA).
func buildRunScenario(o *runOptions) *config.Scenario {
	nameSet, durationSet, usersSet, rampUpSet, rpsSet, targetRPSSet, timeoutSet, arrivalRateSet := o.explicitFlags()

	// --steps selects the staircase profile; its plan determines both the
	// concurrency ceiling and the run length.
	if o.findLimit {
		if o.stepsRaw != "" {
			fatal(fmt.Errorf("use either --steps or --find-limit, not both"))
		}
		start := o.users
		if start < 1 {
			start = 10
		}
		if o.stages < 1 {
			fatal(fmt.Errorf("--stages must be at least 1"))
		}
		o.steps = config.FindLimitSteps(start, o.stages)
		o.profile = config.ProfileStep
		o.stopOnCrash = true
		o.capacitySearch = true
	}
	if o.stepsRaw != "" {
		steps, err := parseSteps(o.stepsRaw)
		if err != nil {
			fatal(err)
		}
		if o.stepDuration < 1 {
			fatal(fmt.Errorf("--step-duration must be at least 1 second"))
		}
		o.steps = steps
		o.profile = config.ProfileStep
	}

	// burst: a short, maximum-speed volley — every user from t=0, no RPS cap.
	// Defaults to a 3-second window unless --duration is given explicitly.
	if o.profile == "burst" && !durationSet {
		o.duration = 3
	}

	var scenario *config.Scenario
	switch {
	case o.openapiSpec != "":
		if o.configPath != "" {
			fatal(fmt.Errorf("use either --config or --openapi, not both"))
		}
		spec, err := openapiimport.Load(o.openapiSpec)
		if err != nil {
			fatal(err)
		}
		base := spec.BaseURL(strings.TrimRight(o.url, "/"))
		if base == "" {
			fatal(fmt.Errorf("--openapi requires a base URL (set servers[0].url in spec or pass --url)"))
		}
		eps := spec.Endpoints()
		if len(eps) == 0 {
			fatal(fmt.Errorf("openapi spec has no usable HTTP endpoints"))
		}
		sc := &config.Scenario{Name: o.name, BaseURL: base}
		for i, ep := range eps {
			p := openapiimport.SubstitutePathParams(ep.Path, "1")
			name := fmt.Sprintf("%s %s", strings.ToLower(ep.Method), ep.Path)
			step := config.Step{Name: name, Type: "http", Method: ep.Method, URL: base + p, Timeout: o.timeout}
			if step.Timeout <= 0 {
				step.Timeout = 10
			}
			if ep.Method == "POST" || ep.Method == "PUT" || ep.Method == "PATCH" {
				step.Headers = map[string]string{"Content-Type": "application/json"}
				step.Body = "{}"
			}

			_ = i
			sc.Steps = append(sc.Steps, step)
			if len(sc.Steps) >= 25 {
				break
			} // keep quick-runner lightweight
		}
		// Sift open-core keeps OpenAPI mode safe (discovery/load/SLA prep only).
		// Active BOLA/race/exploitation is exclusive to AEGIS-CORE.
		// set defaults
		if o.profile == "" {
			o.profile = "steady"
		}
		if o.users <= 0 {
			o.users = 1
		}
		if o.duration <= 0 {
			o.duration = 10
		}
		sc.Profile = config.Profile{Type: o.profile, Users: o.users, Duration: o.duration, RampUp: o.rampUp, RPS: o.rps, TargetRPS: o.targetRPS}
		if err := sc.Profile.Normalize(); err != nil {
			fatal(err)
		}
		scenario = sc
	case o.configPath != "":
		sc, err := config.Load(o.configPath)
		if err != nil {
			fatal(err)
		}
		if nameSet {
			sc.Name = o.name
		}
		// Explicit CLI flags override config values.
		if usersSet {
			sc.Profile.Users = o.users
		}
		if durationSet {
			sc.Profile.Duration = o.duration
		}
		if rampUpSet {
			sc.Profile.RampUp = o.rampUp
		}
		if rpsSet {
			sc.Profile.RPS = o.rps
		}
		if targetRPSSet {
			sc.Profile.TargetRPS = o.targetRPS
		}
		if timeoutSet {
			sc.Profile.Timeout = o.timeout
		}
		if arrivalRateSet && o.arrivalRate > 0 {
			sc.Profile.TargetRPS = o.arrivalRate
			sc.Profile.Type = "constant-rps"
		}
		// Resolve vault:// / env:// credential references in memory right
		// before execution. Offline scenarios carry none and skip this.
		if config.ScenarioHasSecretRefs(sc) {
			if err := config.ResolveScenarioSecrets(context.Background(), sc, secrets.VaultRefResolverFromEnv()); err != nil {
				fatal(err)
			}
		}
		scenario = sc
	default:
		if o.url == "" {
			fatal(fmt.Errorf("either --config or --url is required\n\nExample: Sift run --url https://api.example.com --users 10 --duration 10"))
		}
		// --arrival-rate is the explicit open-loop scheduler: a fixed arrival
		// schedule (token-bucket paced) with enough workers to absorb
		// backpressure, and coordinated-omission correction on by definition
		// (a late response must not hide the queue time it caused).
		if o.arrivalRate > 0 {
			if o.targetRPS > 0 {
				fatal(fmt.Errorf("--arrival-rate and --target-rps are the same scheduler; set only one"))
			}
			o.targetRPS = o.arrivalRate
			o.profile = "constant-rps"
			o.coordOmission = true
		}
		// When --target-rps is set, automatically use constant-rps profile.
		if o.targetRPS > 0 && o.profile == "steady" {
			o.profile = "constant-rps"
		}
		stepType := ""
		if o.http3 {
			stepType = "http3"
		}
		sc, err := quickScenarioTyped(o.name, o.url, o.method, o.data, o.headers, o.profile,
			o.users, o.duration, o.rampUp, o.spikeUsers, o.spikeWarmup, o.spikeHold,
			o.wavePeriod, o.rps, o.targetRPS, o.timeout, o.keepAlive, stepType)
		if err != nil {
			fatal(err)
		}
		scenario = sc
	}

	// A staircase given on the command line overrides the file's profile (and
	// the quick-mode defaults), then re-validates the whole shape.
	if len(o.steps) > 0 {
		scenario.Profile.Type = config.ProfileStep
		scenario.Profile.Steps = o.steps
		scenario.Profile.StepDuration = o.stepDuration
		if o.stopOnCrash {
			scenario.Profile.StopOnCrash = true
		}
		if o.capacitySearch {
			scenario.Profile.CapacitySearch = true
			scenario.Profile.StopOnCrash = true
		}
		if err := scenario.Profile.Normalize(); err != nil {
			fatal(err)
		}
	}
	if o.capacitySearch && len(o.steps) == 0 {
		scenario.Profile.CapacitySearch = true
		scenario.Profile.StopOnCrash = true
		if err := scenario.Profile.Normalize(); err != nil {
			fatal(err)
		}
	}

	if o.tlsFP != "" {
		if !fingerprint.Profile(o.tlsFP).Valid() {
			fatal(fmt.Errorf("unknown -tls-fingerprint %q (valid values: %s)", o.tlsFP, strings.Join(fingerprint.Names(), ", ")))
		}
		scenario.Profile.TLSFingerprint = o.tlsFP
	}
	if o.insecureSkipVerify {
		scenario.Profile.InsecureSkipVerify = true
	}

	// Coordinated-omission correction is only meaningful for paced runs: with
	// no arrival schedule (no limiter) there is nothing to fall behind.
	if o.coordOmission {
		scenario.Profile.CoordinatedOmission = true
		if scenario.Profile.RPS <= 0 && !scenario.Profile.IsConstantRPS() {
			fmt.Fprintln(os.Stderr, "WARNING: --coordinated-omission has no effect without pacing; add --target-rps or --rps")
		}
	}

	applyRunSLA(scenario, o)
	return scenario
}

// explicitFlags reports which flags the operator actually set, so --name only
// overrides a scenario's name when it was given on the command line.
func (o *runOptions) explicitFlags() (nameSet, durationSet, usersSet, rampUpSet, rpsSet, targetRPSSet, timeoutSet, arrivalRateSet bool) {
	o.fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "name":
			nameSet = true
		case "duration":
			durationSet = true
		case "users":
			usersSet = true
		case "ramp-up":
			rampUpSet = true
		case "rps":
			rpsSet = true
		case "target-rps":
			targetRPSSet = true
		case "timeout":
			timeoutSet = true
		case "arrival-rate":
			arrivalRateSet = true
		}
	})
	return
}

// applyRunSLA overlays the --expect-* flags onto the scenario SLA.
func applyRunSLA(scenario *config.Scenario, o *runOptions) {
	sla := scenario.SLA
	if sla == nil {
		sla = &config.SLA{}
	}
	if o.expectP99 > 0 {
		sla.MaxP99Ms = o.expectP99
	}
	if o.expectAvg > 0 {
		sla.MaxAvgMs = o.expectAvg
	}
	if o.expectErrRate > 0 {
		sla.MaxErrorRatePct = o.expectErrRate
	}
	if o.expectMinRPS > 0 {
		sla.MinRPS = o.expectMinRPS
	}
	if !sla.Empty() {
		scenario.SLA = sla
	}
}

// parseSteps parses the comma-separated staircase plan ("5,10,20,40").
func parseSteps(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("--steps: %q is not a positive user count", p)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--steps needs at least one user count (e.g. 5,10,20,40)")
	}
	return out, nil
}

func (o *runOptions) normalizeMode() {
	o.mode = strings.ToLower(strings.TrimSpace(o.mode))
	if o.mode != "cli" && o.mode != "dashboard" {
		fatal(fmt.Errorf("invalid --mode %q: must be 'cli' or 'dashboard'", o.mode))
	}
}
