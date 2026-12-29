// Command Sift-scan is the standalone TLS/WAF/HTTP deep scanner.
//
// On top of the existing fingerprinting phases it wires the OWASP Top 10
// checker and the shared safety gate (scanner.Guard): every vulnerability probe
// goes through the gate, so the scope allowlist, the intrusive opt-in, the
// total request budget, the per-host rate limit, the per-request timeout and
// dry-run all apply. The authorization policy (OpScan) is evaluated before any
// network work, mirroring the main binary's gate.
//
// Honesty rule: a category for which no probe reached the server is reported as
// NOT TESTED, never as PASS. Coverage, not confidence.
package scancmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
	"github.com/asadbekabdulboqiyev/sift/internal/sarifexport"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
	"github.com/asadbekabdulboqiyev/sift/internal/ticketing"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

// version is stamped at build time: go build -ldflags "-X buildVersion=0.18.1"
var buildVersion = version.Version

const (
	// authzDeniedExitCode is returned when the authorization policy blocks the
	// scan. It is distinct from 1 (runtime error) and 2 (bad usage) so CI can
	// tell "the tool broke" from "the policy refused".
	authzDeniedExitCode = 3

	// usageExitCode is the flag/configuration error exit code, matching Go's
	// flag package convention.
	usageExitCode = 2

	// statusNotTested marks an OWASP category for which NO probe reached the
	// server (the gate refused it, dry-run was on, or the connection failed).
	// It is deliberately distinct from PASS: an untested category is not a
	// clean one.
	statusNotTested = "NOT TESTED"
)

// ── repeatable string flag ──────────────────────────────────────────────────

// stringSliceFlag is a repeatable string flag (--allow, --enable). It is
// registered as a pointer so flag.Value is satisfied and an empty value prints
// as "", which keeps the "(default ...)" hint out of the usage listing.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func isVersionArg(arg string) bool {
	switch arg {
	case "version", "--version", "-version", "-v":
		return true
	}
	return false
}

// Run executes the scan CLI with args being the command line after the
// command name. The standalone sift-scan binary and `Sift scan` share it.
func Run(args []string) {
	if len(args) > 0 && isVersionArg(args[0]) {
		fmt.Printf("Sift-scan v%s\n", version.Full())
		return
	}
	fs := flag.NewFlagSet("Sift-scan", flag.ContinueOnError)
	// Friendly flag errors + consistent help (exit 2 on usage errors).
	fs.Init("Sift-scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	target := fs.String("target", "", "Target host to scan (e.g. example.com or example.com:9999)")
	port := fs.Int("port", 443, "Target port (ignored if --target already carries a port)")
	outputJSON := fs.String("output-json", "", "Export results to JSON file")
	createTickets := fs.Bool("create-tickets", false, "Create local issue tickets from scan findings")
	minSeverity := fs.String("min-severity", "high", "Minimum severity for --create-tickets (info|low|medium|high|critical)")
	ticketStore := fs.String("ticket-store", "", "Issue ticket store path (default ~/.sift/tickets.json)")
	format := fs.String("format", "", "Output format: json, sarif")
	sarifOut := fs.String("sarif-out", "", "Write SARIF 2.1.0 report to this file")
	scanAll := fs.Bool("all", false, "Run all scans (TLS + HTTP + WAF + Security)")
	tlsOnly := fs.Bool("tls", false, "TLS scan only")
	httpOnly := fs.Bool("http", false, "HTTP fingerprint only")
	wafOnly := fs.Bool("waf", false, "WAF detection only")
	securityOnly := fs.Bool("security", false, "Security headers only")

	// OWASP Top 10 phase.
	owaspEnabled := fs.Bool("owasp", false, "Run the OWASP Top 10 checker (A01-A10) through the safety gate")
	pathFlag := fs.String("path", "", "Comma-separated extra base paths to probe (e.g. /,/login); empty means the target URL")

	// Safety gate (scanner.Guard).
	rate := fs.Float64("rate", scanner.DefaultRPS, "Per-host requests per second permitted by the safety gate")
	budget := fs.Int64("budget", scanner.DefaultMaxRequests, "Total request budget for the safety gate")
	timeoutSec := fs.Int("timeout", 10, "Per-request timeout in seconds")
	var allow stringSliceFlag
	fs.Var(&allow, "allow", "Scope pattern to allow (repeatable): host, *.domain, CIDR, optional :port, optional '/pathPrefix'")
	allowAll := fs.Bool("allow-all", false, "Bypass the scope allowlist (does not relax the intrusive gate)")
	passiveEnabled := fs.Bool("passive", false, "Run the passive response/header check family")
	http3Enabled := fs.Bool("http3", false, "With -passive, also probe HTTP/3 (QUIC) capability over UDP (HTTPS targets only)")
	intrusiveEnabled := fs.Bool("intrusive", false, "Allow intrusive probes (injection, traversal, logins, SSRF)")
	allowPost := fs.Bool("allow-post", false, "Let intrusive probes also use POST form bodies (a second carrier; off by default)")
	yes := fs.Bool("yes", false, "Confirm you have explicit authorization to test the target (non-interactive)")
	acceptTerms := fs.Bool("accept-terms", false, "Alias for --yes")
	var enable stringSliceFlag
	fs.Var(&enable, "enable", "Intrusive probe family (repeatable): "+strings.Join(intrusiveFamilyNames(), ", "))
	dryRun := fs.Bool("dry-run", false, "Evaluate policy and send nothing")
	verbose := fs.Bool("verbose", false, "Verbose output (per-path detail, coverage counts)")

	// Authorization gate (OpScan).
	authorized := fs.String("authorized", "", "Authorization ticket id naming an entry approved with `authorize add`")
	policyPath := fs.String("policy", "", "Authorization policy JSON (default ~/.Sift/authz.json)")
	auditLog := fs.String("audit-log", "", "Append-only audit log path; when set, the authorization decision is recorded")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `
╔═══════════════════════════════════════════════════════════════╗
║  Sift scan — TLS/WAF Deep Scanner + Fingerprinting  ║
║                                                               ║
║  Scan servers for:                                            ║
║  • TLS cipher suites, cert chain, version vulnerabilities     ║
║  • WAF fingerprinting (Cloudflare, Akamai, AWS WAF, etc.)    ║
║  • HTTP technology detection (server, frameworks, languages)  ║
║  • Security headers audit (HSTS, CSP, CORS, etc.)           ║
║  • Vulnerability detection with risk scoring                 ║
║  • OWASP Top 10 (A01-A10) through a fail-closed safety gate  ║
╚═══════════════════════════════════════════════════════════════╝

Usage:
  Sift-scan -target example.com [flags]

Every vulnerability probe goes through the safety gate: scope allowlist,
request budget, per-host rate limit, intrusive opt-in and dry-run.

Flags:
`)
		cliux.PrintFlagList(os.Stderr, flag.CommandLine)
		fmt.Fprintf(os.Stderr, `
Safety:
  The scope defaults to the host named by --target (hostname only, no port,
  no path); it is printed so nothing is implicit. Intrusive probes (the
  A03/A05/A07/A10 OWASP categories and every --enable family) are OFF unless
  --intrusive or --enable is given. --allow-post lets them also send POST form
  bodies (off by default).

Examples:
  # Full scan
  Sift-scan -target example.com -all

  # OWASP Top 10 against the named host (non-intrusive categories only)
  Sift-scan -target example.com -owasp

  # OWASP Top 10 with intrusive probes, extra paths and a JSON export
  Sift-scan -target example.com -owasp -intrusive -path /,/login -output-json scan.json

  # Preview exactly what the gate would allow, sending nothing
  Sift-scan -target example.com -owasp -dry-run

  # TLS scan only
  Sift-scan -target example.com -port 443 -tls

  # WAF detection
  Sift-scan -target example.com -waf

  # Security headers audit
  Sift-scan -target example.com -security

  # Export to JSON
  Sift-scan -target example.com -all -output-json scan.json

  # Export to SARIF (GitHub code scanning)
  Sift-scan -target example.com -all -format sarif -sarif-out sift-scan.sarif
`)
	}

	cliux.Parse(fs, args, flag.Usage, cliux.Options{
		Command: "scan",
		FlagSet: fs,
		Examples: []string{
			"Sift scan -target example.com -all",
			"Sift scan -target example.com -owasp -dry-run",
		},
	})

	if *target == "" {
		fmt.Fprintln(os.Stderr, "Error: --target is required.")
		fmt.Fprintln(os.Stderr, "Example: Sift scan -target example.com -all")
		fmt.Fprintln(os.Stderr, "")
		flag.Usage()
		os.Exit(1)
	}

	// Default: safe passive scan when no mode selected (free, no ownership proof needed).
	explicitMode := *scanAll || *tlsOnly || *httpOnly || *wafOnly || *securityOnly || *owaspEnabled || *passiveEnabled || *intrusiveEnabled || len(enable) > 0
	if !explicitMode {
		*passiveEnabled = true
		fmt.Println("  Tip: running safe passive checks (headers/TLS/metadata) by default.")
		fmt.Println("       Use --all/--owasp/--intrusive for deeper authorized active tests.")
		fmt.Println()
	}

	// Parse --target: a bare host, host:port or a full http(s) URL.
	portSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			portSet = true
		}
	})
	scanHost, scanPort, scanScheme, err := parseScanTarget(*target, *port, portSet)
	if err != nil {
		usageError("invalid --target: %v", err)
	}
	// The HTTP probes speak the target's own scheme; a bare host:port keeps the
	// historical heuristic (https on 443, http otherwise).
	httpScheme := scanScheme
	if httpScheme == "" {
		if scanPort == 443 {
			httpScheme = "https"
		} else {
			httpScheme = "http"
		}
	}
	hostPort := net.JoinHostPort(scanHost, strconv.Itoa(scanPort))
	if (httpScheme == "http" && scanPort == 80) || (httpScheme == "https" && scanPort == 443) {
		// Omit the scheme's default port from the displayed URL.
		hostPort = scanHost
		if strings.Contains(scanHost, ":") {
			hostPort = "[" + strings.Trim(scanHost, "[]") + "]"
		}
	}
	httpTarget := httpScheme + "://" + hostPort

	// Configuration errors are usage errors (exit 2), resolved before any
	// network work.
	baseURL, err := targetBaseURL(httpTarget, scanPort)
	if err != nil {
		usageError("invalid --target: %v", err)
	}
	intrusiveOpts, enabledFamilies, err := parseEnable(enable)
	if err != nil {
		usageError("%v", err)
	}
	intrusiveOpts.AllowPost = *allowPost
	paths := parsePathList(*pathFlag)

	// ── authorization gate (OpScan): before ANY network work ────────────────
	// The TLS/HTTP/WAF/security phases dial the target directly, so the gate
	// must run first, exactly like the main binary.
	// Passive gate exemption applies ONLY when no active scan modes are enabled.
	passiveOnly := *passiveEnabled && !*scanAll && !*tlsOnly && !*httpOnly && !*wafOnly && !*securityOnly && !*owaspEnabled && !*intrusiveEnabled && len(enable) == 0
	approvedClass, authzAllowed, gateRule, authzErr := enforceScanAuthz(baseURL, scanGateOptions{
		policyPath: *policyPath,
		auditPath:  *auditLog,
		authorized: *authorized,
		passive:    passiveOnly,
	})
	if authzErr != nil {
		fatal(authzErr)
	}
	if !authzAllowed {
		os.Exit(authzDeniedExitCode)
	}
	operatorAuthorized := gateRule == "local-free" || gateRule == "passive-free" || *yes || *acceptTerms || os.Getenv("SIFT_ACCEPT_TERMS") == "1"
	if gateRule == "operator-confirmation" && !operatorAuthorized {
		operatorAuthorized = confirmOperatorAuthorization(baseURL)
	}
	if gateRule == "operator-confirmation" && !operatorAuthorized {
		fmt.Fprintln(os.Stderr, "authorization not confirmed; scan aborted.")
		os.Exit(authzDeniedExitCode)
	}

	fmt.Println("╔═══════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Sift scan — Deep Security Scanner                  ║")
	fmt.Println("╚═══════════════════════════════════════════════════════════════╝")
	fmt.Printf("  Target: %s:%d\n", scanHost, scanPort)
	fmt.Printf("  URL:    %s\n", baseURL)

	// ── safety gate scope ───────────────────────────────────────────────────
	// Never scan more than the operator named: with no --allow and no
	// --allow-all the allowlist is derived from --target itself.
	switch {
	case *allowAll:
		fmt.Println("  scope: ALL HOSTS (--allow-all; intrusive probes still need --intrusive)")
	case len(allow) > 0:
		fmt.Printf("  scope: %s (from --allow)\n", strings.Join(allow, ", "))
	default:
		pattern, scopeErr := derivedScopePattern(baseURL)
		if scopeErr != nil {
			usageError("cannot derive scope from --target: %v", scopeErr)
		}
		allow = append(allow, pattern)
		fmt.Printf("  scope: %s (derived from --target; override with --allow)\n", pattern)
	}
	fmt.Println()

	// ── safety gate ─────────────────────────────────────────────────────────
	guardCfg := scanner.GuardConfig{
		Allow:       allow,
		AllowAll:    *allowAll,
		Intrusive:   *intrusiveEnabled || len(enabledFamilies) > 0,
		RPS:         *rate,
		MaxRequests: *budget,
		Timeout:     time.Duration(*timeoutSec) * time.Second,
		DryRun:      *dryRun,
		DialControl: authz.DialControl(approvedClass),
	}
	guard, guardErr := scanner.NewGuard(guardCfg)
	if guardErr != nil {
		// A malformed allowlist pattern or a non-finite RPS is a configuration
		// error, not something to discover mid-scan.
		fmt.Fprintf(os.Stderr, "Error: %v\n", guardErr)
		os.Exit(usageExitCode)
	}
	if *dryRun {
		fmt.Println("  dry-run: the policy is evaluated, nothing is sent.")
		fmt.Println("  dry-run: TLS/HTTP/WAF/security phases are skipped (they do not go through the safety gate).")
		if reason := gatedPhaseSkipReason(*dryRun); reason != "" {
			fmt.Printf("  dry-run: %s\n", reason)
		}
		fmt.Println()
	}

	start := time.Now()

	result := &scanner.ScanResult{
		Target:   *target,
		ScanTime: start,
	}

	// Phases that will actually run, so the [n/total] numbering is honest.
	runTLS := (*scanAll || *tlsOnly) && !*dryRun
	runHTTP := (*scanAll || *httpOnly) && !*dryRun
	runWAF := (*scanAll || *wafOnly) && !*dryRun
	runSecurity := (*scanAll || *securityOnly) && !*dryRun
	// The gated phases are skipped under dry-run rather than run: parts of the
	// OWASP checker dial outside the safety gate (an HTTP-to-HTTPS redirect
	// probe and a service-port sweep), so running it would send bytes the
	// dry-run promise says must not be sent.
	runOWASP := *owaspEnabled && !*dryRun
	runPassive := *passiveEnabled && !*dryRun
	runIntrusive := len(enabledFamilies) > 0 && !*dryRun

	totalSteps := 0
	for _, on := range []bool{runTLS, runHTTP, runWAF, runSecurity, runOWASP, runPassive, runIntrusive} {
		if on {
			totalSteps++
		}
	}
	step := 0
	nextStep := func(label string) {
		step++
		fmt.Printf("  [%d/%d] %s...\n", step, totalSteps, label)
	}

	// TLS Scan
	if runTLS {
		nextStep("TLS Scan")
		tlsInfo, err := scanner.ScanTLS(scanHost, scanPort)
		if err != nil {
			fmt.Printf("    ⚠ TLS scan error: %v\n", err)
		} else {
			result.TLS = tlsInfo
			printTLSInfo(tlsInfo)
		}
	}

	// HTTP Fingerprint
	if runHTTP {
		nextStep("HTTP Fingerprint")
		httpInfo, err := scanner.ScanHTTP(httpTarget)
		if err != nil {
			fmt.Printf("    ⚠ HTTP scan error: %v\n", err)
		} else {
			result.HTTP = httpInfo
			printHTTPInfo(httpInfo)
		}
	}

	// WAF Detection
	if runWAF {
		nextStep("WAF Detection")
		wafInfo, err := scanner.ScanWAF(httpTarget)
		if err != nil {
			fmt.Printf("    ⚠ WAF scan error: %v\n", err)
		} else {
			result.WAF = wafInfo
			printWAFInfo(wafInfo)
		}
	}

	// Security Headers
	if runSecurity {
		nextStep("Security Headers")
		secInfo, err := scanner.ScanSecurity(httpTarget)
		if err != nil {
			fmt.Printf("    ⚠ Security scan error: %v\n", err)
		} else {
			result.Security = secInfo
			printSecurityInfo(secInfo)
		}
	}

	// OWASP Top 10
	var owaspResults *owaspExport
	if runOWASP {
		nextStep("OWASP Top 10 Check")
		bases := owaspBaseURLs(baseURL, paths)
		if *verbose && len(bases) > 1 {
			fmt.Printf("    routes: %s\n", strings.Join(bases, ", "))
		}
		owaspResults = runOWASPScan(bases, guard, result.TLS, result.Security, result.HTTP)
		printOWASP(owaspResults, *verbose)
		if ids := notTestedIDs(owaspResults); len(ids) > 0 {
			fmt.Printf("  %s NOT TESTED — %s\n", strings.Join(ids, "/"),
				notTestedReason(ids, guardCfg.Intrusive, *dryRun, guard.Stats()))
		}
	}

	// Passive checks
	var passiveFindings []scanner.Vulnerability
	if runPassive {
		nextStep("Passive Checks")
		passive, err := scanner.NewPassiveScanner(baseURL, guard, scanner.PassiveOptions{Paths: paths, HTTP3: *http3Enabled})
		if err != nil {
			fmt.Printf("    ⚠ passive scan error: %v\n", err)
		} else {
			passiveFindings = passive.ScanAll(context.Background())
			printProbeFindings(passiveFindings, *verbose)
			if *verbose {
				for _, n := range passive.Notes() {
					fmt.Printf("    note: %s %s: %s (%s)\n", n.Method, n.URL, n.Err, n.Sentinel)
				}
			}
		}
	}

	// Intrusive probes
	var intrusiveFindings []scanner.Vulnerability
	if runIntrusive {
		nextStep("Intrusive Probes")
		intrusive, err := scanner.NewIntrusiveScanner(baseURL, guard, intrusiveOpts)
		if err != nil {
			fmt.Printf("    ⚠ intrusive scan error: %v\n", err)
		} else {
			if *verbose {
				fmt.Printf("    families: %s\n", strings.Join(intrusive.Enabled(), ", "))
			}
			intrusiveFindings = intrusive.ScanAll(context.Background())
			printProbeFindings(intrusiveFindings, *verbose)
		}
	}

	// Safety-gate accounting, so a quiet result can be told apart from a
	// refused one.
	if runOWASP || runPassive || runIntrusive || *dryRun {
		fmt.Println()
		printGuardStats(guard.Stats())
	}

	result.Duration = time.Since(start)

	// Vulnerabilities
	fmt.Println()
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("  VULNERABILITIES & RISK SCORE")
	fmt.Println("═══════════════════════════════════════════════════════════════")

	result.Vulns = calculateVulns(result)
	result.RiskScore = calculateRiskScore(result)
	enrichScanRemediations(result)

	for _, v := range result.Vulns {
		severityIcon := map[string]string{
			"critical": "🔴",
			"high":     "🟠",
			"medium":   "🟡",
			"low":      "🔵",
			"info":     "⚪",
		}
		fmt.Printf("  %s [%s] %s\n", severityIcon[v.Severity], strings.ToUpper(v.Severity), v.Title)
		fmt.Printf("     %s\n", v.Description)
		rem := v.Remediation
		if rem == "" {
			rem = remediate.FixSnippet(v.Title, v.Description, v.ID)
		}
		if rem != "" {
			fmt.Printf("     Fix: %s\n", rem)
		}
		fmt.Println()
	}

	// Risk Score
	riskColor := "🟢"
	if result.RiskScore < 70 {
		riskColor = "🟡"
	}
	if result.RiskScore < 40 {
		riskColor = "🟠"
	}
	if result.RiskScore < 20 {
		riskColor = "🔴"
	}

	fmt.Printf("  %s Risk Score: %d/100\n", riskColor, result.RiskScore)
	fmt.Printf("  Scan Duration: %s\n", result.Duration.Round(time.Millisecond))
	fmt.Println("═══════════════════════════════════════════════════════════════")

	// Export JSON
	wantJSON := *outputJSON != "" || strings.EqualFold(*format, "json") || *createTickets
	if wantJSON && *outputJSON == "" {
		*outputJSON = "sift-scan-report.json"
	}
	if *outputJSON != "" {
		f, err := os.Create(*outputJSON)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ Failed to create JSON: %v\n", err)
			os.Exit(1)
		}
		export := &scanExport{
			ScanResult:         result,
			OWASP:              owaspResults,
			Passive:            passiveFindings,
			Intrusive:          intrusiveFindings,
			OperatorAuthorized: operatorAuthorized,
		}
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		if err := enc.Encode(export); err != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "  ⚠ Failed to write JSON report: %v\n", err)
			os.Exit(1)
		}
		if err := f.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ Failed to close JSON report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n  JSON report: %s\n", *outputJSON)
		if *createTickets {
			store := ticketing.NewLocalStore(*ticketStore)
			res, err := store.ExportFromReport(context.Background(), *outputJSON, *minSeverity, false)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  ⚠ Failed to create tickets: %v\n", err)
			} else {
				fmt.Printf("  Tickets: created=%d duplicates=%d skipped=%d store=%s\n", len(res.Created), len(res.Duplicates), res.Skipped, store.Path)
				if len(res.Created) > 0 {
					fmt.Printf("  Next: sift ticket list --store %s\n", store.Path)
				}
			}
		}
	} else if *createTickets {
		fmt.Fprintf(os.Stderr, "  ⚠ --create-tickets requires JSON report generation\n")
	}

	// Export SARIF
	wantSARIF := strings.EqualFold(*format, "sarif") || *sarifOut != ""
	if wantSARIF {
		if *sarifOut == "" {
			*sarifOut = "sift-scan.sarif"
		}
		findings := make([]sarifexport.Finding, 0, len(result.Vulns))
		for _, v := range result.Vulns {
			rem := v.Remediation
			if rem == "" {
				rem = remediate.FixSnippet(v.Title, v.Description, v.ID)
			}
			findings = append(findings, sarifexport.Finding{RuleID: v.ID, Severity: v.Severity, Title: v.Title, Description: v.Description, Remediation: rem, Location: result.Target})
		}
		doc := sarifexport.Build("sift-scan", version.Full(), findings)
		if err := sarifexport.WriteFile(*sarifOut, doc); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠ Failed to write SARIF: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("  SARIF report: %s\n", *sarifOut)
	}
}

// ── errors ──────────────────────────────────────────────────────────────────

// fatal prints a runtime error and exits 1.
func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

// usageError prints a configuration error, the usage, and exits 2.
func usageError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	fmt.Fprintln(os.Stderr, "")
	flag.Usage()
	os.Exit(usageExitCode)
}

// ── existing phase printers ─────────────────────────────────────────────────

func printTLSInfo(t *scanner.TLSInfo) {
	fmt.Printf("    Version: %s\n", t.Version)
	fmt.Printf("    Cipher Suite: %s\n", t.CipherSuite)
	fmt.Printf("    Secure: %v\n", t.IsSecure)
	fmt.Printf("    Forward Secrecy: %v\n", t.ForwardSecrecy)
	fmt.Printf("    HTTP/2: %v\n", t.HTTP2Supported)
	if t.Certificate != nil {
		fmt.Printf("    Certificate Subject: %s\n", t.Certificate.Subject)
		fmt.Printf("    Certificate Issuer: %s\n", t.Certificate.Issuer)
		fmt.Printf("    Key Type: %s %d-bit\n", t.Certificate.KeyType, t.Certificate.KeySize)
		fmt.Printf("    Expires: %s (expired=%v)\n", t.Certificate.NotAfter.Format("2006-01-02"), t.Certificate.IsExpired)
	}
	if len(t.SupportedVersions) > 0 {
		fmt.Printf("    Supported: %s\n", strings.Join(t.SupportedVersions, ", "))
	}
	fmt.Println()
}

func printHTTPInfo(h *scanner.HTTPInfo) {
	fmt.Printf("    Server: %s\n", h.Server)
	fmt.Printf("    X-Powered-By: %s\n", h.XPoweredBy)
	fmt.Printf("    HTTP Version: %s\n", h.HTTPVersion)
	if len(h.Technologies) > 0 {
		fmt.Printf("    Technologies: %s\n", strings.Join(h.Technologies, ", "))
	}
	if len(h.Methods) > 0 {
		fmt.Printf("    Allowed Methods: %s\n", strings.Join(h.Methods, ", "))
	}
	if h.CORS != nil && h.CORS.AllowOrigin != "" {
		fmt.Printf("    CORS Origin: %s\n", h.CORS.AllowOrigin)
	}
	fmt.Println()
}

func printWAFInfo(w *scanner.WAFInfo) {
	if w.Detected {
		fmt.Printf("    Detected: ✅ %s (%s)\n", w.Name, w.Vendor)
		fmt.Printf("    Confidence: %.1f%%\n", w.Confidence)
		if len(w.Indicators) > 0 {
			fmt.Printf("    Indicators: %s\n", strings.Join(w.Indicators[:min(5, len(w.Indicators))], ", "))
		}
	} else {
		fmt.Println("    Detected: ❌ No WAF found")
	}
	fmt.Println()
}

func printSecurityInfo(s *scanner.SecurityInfo) {
	fmt.Printf("    Score: %d/100\n", s.Score)
	for _, d := range s.Details {
		icon := "✅"
		switch d.Status {
		case "missing":
			icon = "❌"
		case "weak":
			icon = "⚠️ "
		case "info":
			icon = "ℹ️ "
		}
		val := d.Value
		if val == "" {
			val = "(not set)"
		}
		fmt.Printf("    %s %s: %s\n", icon, d.Header, val)
	}
	if len(s.MissingHeaders) > 0 {
		fmt.Printf("    Missing: %s\n", strings.Join(s.MissingHeaders, ", "))
	}
	fmt.Println()
}

// calculateVulns and calculateRiskScore are thin entry points into the shared
// canonical rules. The copies that used to live here drifted from the scanner
// (deprecated TLS and weak-cipher IDs, SEC-* casing, no-WAF findings), so one
// target could produce two different reports depending on which binary ran it.
func calculateVulns(r *scanner.ScanResult) []scanner.Vuln {
	return shared.CalculateVulns(r)
}

func calculateRiskScore(r *scanner.ScanResult) int {
	return shared.CalculateRiskScore(r)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func enrichScanRemediations(result *scanner.ScanResult) {
	if result == nil {
		return
	}
	for i := range result.Vulns {
		if strings.TrimSpace(result.Vulns[i].Remediation) == "" {
			result.Vulns[i].Remediation = remediate.FixSnippet(result.Vulns[i].Title, result.Vulns[i].Description, result.Vulns[i].ID)
		}
	}
}
