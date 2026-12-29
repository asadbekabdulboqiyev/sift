package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/license"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

// buildVersion is the release version, overridden at build time via ldflags.
// Falls back to internal/version.Version (from VERSION file / debug.ReadBuildInfo).
var buildVersion = version.Version

// knownCommands is the source of truth for command suggestions and the
// "unknown command" listing. Keep in sync with the switch in main().
var knownCommands = []string{
	"init", "demo", "run", "replay", "scan", "diff", "dashboard", "ui", "serve", "master", "worker",
	"pentest", "simulate", "xray", "fuzz-logic",
	"fuzz", "dirbust", "jwt", "graphql", "websocket", "templates",
	"crawl", "subdomain", "portscan", "sslscan", "sbom",
	"authorize", "audit", "healthcheck", "doctor", "keygen", "trust", "verify", "certificate", "remediate", "fix", "autopilot", "support", "watchdog", "audit360",
	"baseline", "translog", "issuer", "quorum", "intel", "iso8583", "simulate-attack", "shield", "license", "id", "ticket", "admin",
	"test", "secure", "evidence", "protect", // alias groups; see commandGroups
	"help", "version",
}

// commandGroup is an additive alias: a short group name that forwards to a
// fixed set of existing commands. A group name never shadows a real command.
type commandGroup struct {
	summary  string
	commands []string
}

// contains reports whether name is a real command exposed by the group.
func (g commandGroup) contains(name string) bool {
	for _, c := range g.commands {
		if c == name {
			return true
		}
	}
	return false
}

// commandGroups lists the alias groups exposed in addition to the flat command
// set. Adding a group never removes or renames a direct command.
var commandGroups = map[string]commandGroup{
	"test": {
		summary:  "load and behavior testing",
		commands: []string{"run", "replay", "simulate", "healthcheck"},
	},
	"secure": {
		summary: "security scanning and assessment",
		commands: []string{
			"scan", "pentest", "xray", "fuzz", "dirbust", "jwt", "graphql",
			"websocket", "crawl", "subdomain", "portscan", "sslscan", "templates",
			"audit360",
		},
	},
	"evidence": {
		summary:  "cryptographic evidence, baselines and authorization handling",
		commands: []string{"keygen", "trust", "verify", "certificate", "audit", "authorize", "baseline", "audit360", "translog", "issuer"},
	},
	"protect": {
		summary:  "inline API protection gateway",
		commands: []string{"shield"},
	},
}

func main() {
	// Air-gapped deployments set SIFT_AIR_GAPPED: install the dial guard
	// before any command can open a socket.
	if guard.FromEnv() {
		applyAirGap(true)
	}
	// Resolve additive alias groups before the existing dispatch. Direct
	// command names never enter this path, so their parsing is unchanged.
	resolveGroupAlias()

	// Check for subcommands
	if len(os.Args) > 1 {
		cmd := os.Args[1]
		switch cmd {
		case "init":
			cmdInit()
			return
		case "demo":
			cmdDemo()
			return
		case "run":
			os.Args = os.Args[1:] // keep "run" as [0] for flagset
			cmdRun()
			return
		case "replay":
			cmdReplay()
			return
		case "scan":
			cmdScan()
			return
		case "diff":
			cmdDiff()
			return
		case "dashboard", "serve":
			cmdDashboard()
			return
		case "ui":
			cmdUI()
			return
		case "master":
			cmdMaster()
			return
		case "worker":
			cmdWorker()
			return
		case "pentest":
			cmdPentest()
			return
		case "simulate":
			cmdSimulate()
			return
		case "xray":
			cmdXray()
			return
		case "fuzz":
			cmdFuzz()
			return
		case "fuzz-logic":
			cmdFuzzLogic()
			return
		case "dirbust":
			cmdDirBust()
			return
		case "jwt":
			cmdJWT()
			return
		case "graphql":
			cmdGraphQL()
			return
		case "websocket":
			cmdWebSocket()
			return
		case "crawl":
			cmdCrawl()
			return
		case "subdomain":
			cmdSubdomain()
			return
		case "portscan":
			cmdPortScan()
			return
		case "sslscan":
			cmdSSLScan()
			return
		case "sbom":
			cmdSBOM()
			return
		case "templates":
			cmdTemplates()
			return
		case "authorize":
			cmdAuthorize()
			return
		case "audit":
			cmdAudit()
			return
		case "healthcheck":
			cmdHealthcheck()
			return
		case "doctor":
			cmdDoctor()
			return
		case "keygen":
			cmdKeygen()
			return
		case "trust":
			cmdTrust()
			return
		case "verify":
			cmdVerify()
			return
		case "certificate":
			cmdCertificate()
			return
		case "remediate":
			cmdRemediate()
			return
		case "fix":
			cmdFix()
			return
		case "autopilot":
			cmdAutopilot()
			return
		case "support":
			cmdSupport()
			return
		case "watchdog":
			cmdWatchdog()
			return
		case "baseline":
			cmdBaseline()
			return
		case "audit360":
			cmdAudit360()
			return
		case "translog":
			cmdTranslog()
			return
		case "issuer":
			cmdIssuer()
			return
		case "quorum":
			cmdQuorum()
			return
		case "intel":
			cmdIntel()
			return
		case "iso8583":
			requireEnterprise(license.FeatureISO8583, cmdISO8583)
			return
		case "simulate-attack":
			cmdSimulateAttack()
			return
		case "shield":
			requireEnterprise(license.FeatureShield, cmdShield)
			return
		case "admin":
			cmdAdmin()
			return
		case "id":
			cmdID()
			return
		case "ticket":
			cmdTicket()
			return
		case "license":
			cmdLicense()
			return
		case "help", "--help", "-h":
			printFullHelp()
			return
		case "version", "--version", "-v":
			fmt.Printf("Sift v%s\n", version.Full())
			return
		default:
			unknownCommand(cmd)
			exitProcess(2)
		}
	}

	// No subcommand: if a TTY is attached, show the interactive mode picker
	// (CLI vs Web Server). Otherwise fall back to run for script/CI usage.
	if isInteractiveTerminal() {
		interactivePicker()
		return
	}
	cmdRun()
}

// resolveGroupAlias rewrites os.Args when os.Args[1] names an alias group.
// Direct command names are left untouched, so the switch in main (including
// run's own os.Args reshaping) sees exactly the argv a direct invocation would.
// An unknown or missing subcommand prints a group-specific error and exits 2
// before any command function runs, so no network activity can start.
func resolveGroupAlias() {
	if len(os.Args) < 2 {
		return
	}
	group, ok := commandGroups[os.Args[1]]
	if !ok {
		return
	}

	sub := ""
	if len(os.Args) > 2 {
		sub = os.Args[2]
	}
	if !group.contains(sub) {
		unknownGroupSubcommand(os.Args[1], sub, group)
		exitProcess(2)
		return
	}

	// Drop the group token. The real command now sits at index 1, the shape
	// every command function already expects (run reshapes it once more).
	os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
}

// unknownGroupSubcommand reports an invalid (or missing) subcommand for an
// alias group, listing what that group offers plus an overview of all groups.
// It only prints: no command is dispatched and nothing touches the network.
func unknownGroupSubcommand(group, sub string, g commandGroup) {
	w := os.Stderr
	if sub == "" {
		_, _ = fmt.Fprintf(w, "Error: group %q requires a subcommand.\n\n", group)
	} else {
		_, _ = fmt.Fprintf(w, "Error: unknown command %q for group %q.\n\n", sub, group)
	}

	_, _ = fmt.Fprintf(w, "Available subcommands for 'Sift %s' (%s):\n", group, g.summary)
	for _, c := range g.commands {
		_, _ = fmt.Fprintf(w, "   Sift %s %s\n", group, c)
	}

	_, _ = fmt.Fprintf(w, "\nAll command groups:\n")
	for _, name := range []string{"test", "secure", "evidence"} {
		_, _ = fmt.Fprintf(w, "   %-9s %s\n", name, commandGroups[name].summary)
	}
	_, _ = fmt.Fprintf(w, "\nDirect commands still work, for example 'Sift %s ...'.\n", g.commands[0])
	_, _ = fmt.Fprintf(w, "Run 'Sift --help' for every command and flag.\n")
}

// unknownCommand reports an unrecognized subcommand with a "did you mean"
// suggestion, the command list, and a pointer to --help. Exit code 2 matches
// the usage-error convention used across the CLI.
func unknownCommand(cmd string) {
	w := os.Stderr
	if cliux.IsColorable(w) {
		_, _ = fmt.Fprintf(w, "\x1b[1;31mError:\x1b[0m unknown command %q.\n\n", cmd)
	} else {
		_, _ = fmt.Fprintf(w, "Error: unknown command %q.\n\n", cmd)
	}
	if suggs := cliux.Suggestions(cmd, knownCommands, 3); len(suggs) > 0 {
		_, _ = fmt.Fprintf(w, "Did you mean: %s?\n\n", strings.Join(suggs, " | "))
	}
	_, _ = fmt.Fprintf(w, "Run '%s' with one of these commands:\n", filepath.Base(os.Args[0]))
	for _, c := range knownCommands {
		_, _ = fmt.Fprintf(w, "   %s\n", c)
	}
	_, _ = fmt.Fprintf(w, "\nRun 'Sift --help' to see all commands, flags and examples.\n")
}

// shouldFailGate reports whether the measured error rate should trip the SLA
// gate. A threshold of 0 (or negative) disables the gate. The gate fails only
// when the rate is strictly greater than the threshold.
func shouldFailGate(ratePct, threshold float64) bool {
	return threshold > 0 && ratePct > threshold
}

func printFullHelp() {
	fmt.Fprintf(os.Stderr, `
Sift %s — Ultra-Fast Load Testing & Security Suite

 USAGE
   Sift <command> [flags]

═══════════════════════════════════════════════════════════════════════
 COMMANDS
═══════════════════════════════════════════════════════════════════════

 Core Commands
   init        Auto-detect project/OpenAPI and generate sift.yaml
   demo        Offline local demo (load + scan + remediation + ss-cert)
   run         HTTP/gRPC/WebSocket load test (default)
   replay      Replay real traffic from PCAP/HAR captures
   simulate    Capacity digital twin / what-if simulation from Sift reports
   healthcheck Probe a URL and report whether it is healthy (2xx)
   dashboard   Real-time web dashboard with WebSocket (alias: serve)
   ui          Open the local CISO console in browser
   help        Show this help
   version     Show version

 Security & Audit
   scan        TLS/WAF deep scanner + fingerprinting
   pentest     1-click professional security assessment
   xray        Opt-in host observability (aggregate /proc or runtime) and correlation
   simulate-attack  Bounded, non-destructive adversary emulation with a sealed report
   authorize   Manage target authorizations (allow-list + approvals)
   audit       Show or verify the authorization audit trail
   audit360    Verify or gate a sealed Sift 360° audit report (verify|gate)
   keygen      Create a Sift coordinator keypair (Ed25519, PEM)
   trust       Manage the issuer trust store (pin who you believe)
   verify      Verify a Sift (vpmp/v1) evidence bundle
   baseline    Signed golden-run baselines + CI drift gate (save|check|list|verify)
   certificate Issue/verify an Ed25519-signed security assessment certificate

 Distributed & Ops
   master      Distributed mode — master coordinator
   worker      Distributed mode — worker node
   watchdog    Supervise a child process with backoff restarts and recovery events
   doctor      Pre-flight bank deployment diagnostics (limits, keys, clock, services)
   support     Self-diagnostics and a secret-scrubbed support bundle
   id          Show stable machine fingerprint (for node-locked tickets)
   ticket      Issue tickets from findings (local, zero-CGO) / legacy grant inspect

 Advanced/Experimental
   remediate   Map report findings to virtual patches and Go/Java/Node/Python fixes
   fix         Deterministic AST/rule patches from a report: diff + signed proof + PR
   autopilot   Closed defense loop: discover, virtual-patch, remediate, attest
   translog    Append-only signed evidence log (RFC 6962): append|sth|prove|verify|consistency|anchor|verify-anchor|anchors|witness|cosign-verify|entries
   issuer      Manage issuer statement chains: init|rotate|verify|show
   intel       Signed offline intelligence bundles: import
   iso8583     ISO 8583 card-switch message engine: decode|fuzz
   license     Offline Enterprise license: status | activate | verify

═══════════════════════════════════════════════════════════════════════
 COMMAND GROUPS (additive shortcuts; direct commands above still work)
═══════════════════════════════════════════════════════════════════════
   test       run | replay | simulate | healthcheck
   secure     scan | pentest | xray | fuzz | dirbust | jwt | graphql
              websocket | crawl | subdomain | portscan | sslscan
              audit360
   evidence   keygen | trust | verify | baseline | certificate | audit | authorize | audit360

   Example: Sift secure pentest --target https://example.com --authorized TICKET-1

═══════════════════════════════════════════════════════════════════════
 INDIVIDUAL SCANNERS (each is scope-gated like pentest)
═══════════════════════════════════════════════════════════════════════
   fuzz        Coverage-aware HTTP fuzzer (path/query/body/header mutations)
   fuzz-logic  Stateful fintech logic fuzzer from an OpenAPI spec (amounts, replay, cross-account)
   dirbust     Directory/file brute-forcer
   jwt         Offline JWT weakness analyzer (no network, no gate)
   graphql     GraphQL introspection scanner
   websocket   WebSocket security tester
   crawl       Site spider — discover links, forms and endpoints
   subdomain   Passive subdomain enumeration (crt.sh + DNS)
   portscan    TCP port & service scanner
   sslscan     TLS certificate & configuration analyzer
   templates   YAML detection-template runner (operator-supplied templates)

   Shared gate flags: --authorized --policy --audit-log --notify-webhook
                      --allow --allow-all --dry-run --rate --budget
   Result output:     --json, --output-json <path>  (JSON to stdout / file)

═══════════════════════════════════════════════════════════════════════
 RUN FLAGS — Load Test
═══════════════════════════════════════════════════════════════════════
   --url string             Target URL (required if no --config)
   --config string          YAML scenario file (alternative to --url)
   --users int              Virtual users (default: 10)
   --duration int           Test duration in seconds (default: 10)
   --ramp-up int            Ramp-up time in seconds (default: 0)
   --method string          HTTP method: GET, POST, PUT, DELETE, PATCH
   --data string            Request body (JSON)
   --header string          Header: --header "Key=Value" (repeatable)
   --timeout int            Request timeout in seconds (default: 10)
   --keep-alive             Reuse TCP connections (default: true)
   --name string            Report name (default: "load-test")

   Load Profiles:
   --profile string         steady|soak|linear-ramp|spike|wave|constant-rps
   --target-rps int         Target RPS for constant-rps mode
   --spike-users int        Spike peak users
   --spike-warmup int       Spike warmup seconds
   --spike-hold int         Spike hold seconds
   --wave-period int        Wave period seconds

   Performance:
   --pre-warm               Pre-establish TCP connections before test
   --pre-warm-conns int     Number of pre-warmed connections (default: users)
   --pprof string           Serve Go profiles (heap, goroutine, cpu) on a
                            loopback address while the run is active
   --quiet                  Suppress live progress bar

   Accuracy:
   --coordinated-omission   Correct paced runs for coordinated omission (adds
                            the schedule skew a request waited back to latency)

   SLA Gate (CI/CD):
   --expect-p99-ms float    Max P99 latency in ms (exit 2 if exceeded)
   --expect-error-rate float Max error rate %% (exit 2 if exceeded)
   --expect-min-rps float   Min RPS threshold (exit 2 if below)

   Comparison:
   --compare string         Baseline report JSON for comparison
   --regress-pct float      Max regression %% before exit 2 (default: 20)

   Output:
   --timeline               Save per-second CSV timeline
   --report-dir string      Report output directory (default: "reports")

   Mode:
   --mode string            cli (terminal report, default) | dashboard (real-time web)
   --listen string          Dashboard listen address (default: 127.0.0.1:8888, with --mode dashboard)

═══════════════════════════════════════════════════════════════════════
 REPLAY FLAGS — Traffic Replay
═══════════════════════════════════════════════════════════════════════
   -input string            PCAP or HAR capture file (required)
   -rate string             Replay speed (e.g. 1x, 10x) (default: 1x)
   -concurrency int         Parallel workers (default: 5)
   -tls-key string          TLS private key for HTTPS decryption
   -base-url string         Override target URL
   -validate                Enable response assertions
   -assert-status int       Expected HTTP status code
   -assert-regex string     Expected response body regex
   -output-json string      Save results to JSON file
   -report-dir string       Report output directory

   Filters:
   -methods string          Comma-separated HTTP methods to include (e.g. GET,POST)
   -url-pattern string      URL pattern (glob)
   -status string           Response status codes to include (e.g. 200,404)

═══════════════════════════════════════════════════════════════════════
 SCAN FLAGS — Security Scanner
═══════════════════════════════════════════════════════════════════════
   -target string           Target host:port (required)
   -tls                     Run TLS scanner
   -waf                     Run WAF detection
   -http                    Run HTTP fingerprinting
   -all                     Run all scanners
   -json string             Save results to JSON file

═══════════════════════════════════════════════════════════════════════
 DASHBOARD FLAGS — Web Dashboard
═══════════════════════════════════════════════════════════════════════
   -listen string           Address to listen on (default: "127.0.0.1:8888")

═══════════════════════════════════════════════════════════════════════
 MASTER FLAGS — Distributed Coordinator
═══════════════════════════════════════════════════════════════════════
   --workers string         Comma-separated worker addresses (required)
   --url string             Target URL (required)
   --users int              Total virtual users (default: 10)
   --duration int           Test duration in seconds (default: 10)
   --listen string          Master gRPC address (default: ":50051")
   --compare string         Baseline report for comparison
   --regress-pct float      Max regression %% (default: 20)

═══════════════════════════════════════════════════════════════════════
 WORKER FLAGS — Distributed Worker
═══════════════════════════════════════════════════════════════════════
   --listen string          Worker gRPC address (default: ":50052")

═══════════════════════════════════════════════════════════════════════
 PENTEST FLAGS — 1-Click Security Assessment (14 phases)
═══════════════════════════════════════════════════════════════════════
   --target string        Target URL or domain (required)
   --depth int            Scan depth: 1=quick, 2=standard, 3=deep (default: 2)
   --output string        Output directory (default: reports/pentest-{target}-{ts})
   --format string        Report format: html,json,markdown,pdf,professional,all
                          (pdf=client-ready PDF, professional=PDF+HTML+MD) (default: all)
   --scope string         Scope: full,web,network (default: full)
   --threads int          Parallel threads (default: 10)
   --timeout int          Request timeout in seconds (default: 10)
   --skip-load-test       Skip load testing phase
   --verbose              Show detailed progress

 AUTHENTICATED SCANNING — test behind login (where most bugs live)
   --auth-form URL        Form login URL, e.g. https://site.com/login
   --auth-user string     Login username
   --auth-pass string     Login password
   --auth-user-field      Username field name (default: username)
   --auth-pass-field      Password field name (default: password)
   --auth-cookie string   Raw cookie header instead of form login
   --auth-header string   Static header 'Name: Value' (e.g. Authorization: Bearer x)

 ATTACK SURFACE & INTEL
   --crawl                Crawl target to discover endpoints/forms (default: true)
   --max-pages int        Max pages to crawl (default: 50)
   --nvd                  Query live NVD database, 240K+ CVEs (default: true)
   --compliance string    Frameworks: pci-dss,soc2,iso27001,none (default: all three)

═══════════════════════════════════════════════════════════════════════
 QUICK EXAMPLES
═══════════════════════════════════════════════════════════════════════

  # Simple load test
  Sift run --url https://api.example.com --users 100 --duration 60

  # Constant RPS mode (1000 requests/sec)
  Sift run --url https://api.example.com --target-rps 1000 --duration 30

  # Pre-warm connections (zero handshake overhead)
  Sift run --url https://api.example.com --users 100 --pre-warm

  # SLA gate for CI/CD (exit code 2 on failure)
  Sift run --url https://api.example.com --users 50 --duration 30 \
    --expect-p99-ms 200 --expect-error-rate 1

  # Compare with baseline (detect regressions)
  Sift run --url https://api.example.com --users 50 --duration 30 \
    --compare reports/baseline.json --regress-pct 20

  # Replay production traffic at 10x speed
  Sift replay -input traffic.har -rate 10x -concurrency 20

  # Scan server security
  Sift scan -target example.com -all

  # Start web dashboard (loopback only by default)
  Sift dashboard

  # Expose on all interfaces (warns: no auth)
  Sift dashboard -listen :8888

  # Distributed load test
  Sift master --workers host1:50052,host2:50052 --url URL --users 1000
  Sift worker --listen :50052

  # YAML scenario file
  Sift run --config examples/login-flow.yaml

  # Spike test
  Sift run --url https://api.example.com --users 100 --duration 60 \
    --profile spike --spike-users 500 --spike-warmup 10 --spike-hold 20

  # 1-click security assessment
  Sift pentest --target https://example.com --depth 2 --verbose

  # Individual scanners (each is scope-gated; add --authorized <ticket> for pentest-grade ops)
  Sift fuzz    --target https://example.com --path /item/{id} --mutations 200
  Sift dirbust --target https://example.com
  Sift crawl   --target https://example.com --depth 3
  Sift subdomain --target https://example.com
  Sift portscan --target https://example.com --ports 22,80,443
  Sift sslscan --target https://example.com
  Sift graphql --target https://example.com/graphql
  Sift websocket --url wss://example.com/socket

  # Offline JWT analysis (no network, no gate) — token is never echoed back
  Sift jwt --token eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.

  # Preview any scanner's probe policy without sending a byte
  Sift dirbust --target https://example.com --dry-run

  # Quiet mode (no progress bar, for scripts)
  Sift run --url https://api.example.com --users 100 --duration 60 --quiet

  # Real-time web dashboard output (open browser, press Start)
  Sift run --url https://api.example.com --users 100 --duration 60 --mode dashboard

═══════════════════════════════════════════════════════════════════════
 WARNING: Only test systems you own or have explicit permission to test.
          Unauthorized load testing is illegal.
═══════════════════════════════════════════════════════════════════════
`, buildVersion)
}
