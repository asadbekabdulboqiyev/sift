package replaycmd

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
	"github.com/asadbekabdulboqiyev/sift/internal/replay"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

func isVersionArg(arg string) bool {
	switch arg {
	case "version", "--version", "-version", "-v":
		return true
	}
	return false
}

// Run executes the replay CLI with args being the command line after the
// command name (what os.Args[1:] would be). Both the standalone sift-replay
// binary and `Sift replay` call this, so the two entry points can never
// drift apart.
func Run(args []string) {
	if len(args) > 0 && isVersionArg(args[0]) {
		fmt.Printf("Sift-replay v%s\n", version.Full())
		return
	}
	// Friendly flag errors + consistent help (exit 2 on usage errors).
	fs := flag.NewFlagSet("Sift-replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	// Flags
	inputFile := fs.String("input", "", "PCAP or HAR file to replay")
	rate := fs.String("rate", "1x", "Replay rate multiplier (e.g. 1x, 5x, 10x, 100x)")
	concurrency := fs.Int("concurrency", 10, "Number of concurrent replay workers")
	duration := fs.String("duration", "", "Max replay duration (e.g. 30s, 5m)")
	baseURL := fs.String("base-url", "", "Override target base URL")
	allowOriginal := fs.Bool("allow-original-destinations", false, "Allow replaying to hosts recorded in the capture (unsafe for untrusted captures)")
	skipTLS := fs.Bool("skip-tls-verify", false, "Skip TLS certificate verification")
	pace := fs.String("pace", "timing", "Pacing mode: timing (capture-accurate, default), rps (fixed requests/sec), legacy (1s/rate)")
	rpsFlag := fs.Float64("rps", 0, "Target requests per second (used with --pace rps)")
	followRedirects := fs.Bool("follow-redirects", false, "Follow HTTP redirects (up to 10)")
	methods := fs.String("methods", "", "Filter by HTTP methods (e.g. GET,POST)")
	urlPattern := fs.String("url-pattern", "", "Filter by URL pattern (glob)")
	statusCodes := fs.String("status", "", "Filter by response status codes (e.g. 200,404)")
	validate := fs.Bool("validate", false, "Run response assertions")
	assertStatus := fs.String("assert-status", "", "Assert response status code")
	assertRegex := fs.String("assert-regex", "", "Assert response body matches regex")
	outputJSON := fs.String("output-json", "", "Export results to JSON file")
	outputCSV := fs.String("output-csv", "", "Export latency data to CSV file")
	reportDir := fs.String("report-dir", "reports", "Directory for reports")
	tlsKey := fs.String("tls-key", "", "TLS private key file for decryption")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file for decryption")

	// Shared authorization surface: policy, ticket, audit and webhook are
	// identical to cmd/sift's so an authorization approved there authorizes a replay.
	bindReplayGateFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `
╔═══════════════════════════════════════════════════════════════╗
║  Sift replay — Real Traffic Replay Engine            ║
║                                                               ║
║  Replay captured production traffic at configurable speed.    ║
║  Supports PCAP (gopacket) and HAR (browser export).          ║
╚═══════════════════════════════════════════════════════════════╝

Usage:
  Sift-replay [flags]

Flags:
`)
		cliux.PrintFlagList(os.Stderr, fs)
		fmt.Fprintf(os.Stderr, `
Examples:
  # Replay HAR at 10x speed
  Sift-replay -input traffic.har -rate 10x

  # Replay HAR at real-time capture pace (timing-accurate, the default)
  Sift-replay -input traffic.har -pace timing

  # Constant-rate replay
  Sift-replay -input traffic.har -pace rps -rps 50

  # Legacy fixed pacing (1s per rate unit)
  Sift-replay -input traffic.har -rate 10x -pace legacy

  # Replay PCAP at 50x with 50 workers, filter GET requests
  Sift-replay -input capture.pcap -rate 50x -concurrency 50 -methods GET

  # Replay with response validation
  Sift-replay -input traffic.har -rate 5x -validate -assert-status 200

  # Replay with custom TLS keys
  Sift-replay -input capture.pcap -tls-key client.key -tls-cert client.crt -rate 10x

  # Replay with base URL override (redirect to staging)
  Sift-replay -input traffic.har -base-url https://staging.example.com -rate 5x
`)
	}

	cliux.Parse(fs, args, flag.Usage, cliux.Options{
		Command: "replay",
		FlagSet: fs,
		Examples: []string{
			"Sift replay -input traffic.har -rate 10x",
		},
	})

	if *inputFile == "" {
		fmt.Fprintln(os.Stderr, "Error: --input is required.")
		fmt.Fprintln(os.Stderr, "Example: Sift replay -input traffic.har -rate 10x")
		fmt.Fprintln(os.Stderr, "")
		flag.Usage()
		exitProcess(1)
	}

	// Parse rate multiplier
	rateMultiplier, err := parseRate(*rate)
	if err != nil {
		fatalf("Invalid rate: %v", err)
	}

	// Resolve pacing mode
	var pacing replay.ReplayPacing
	switch *pace {
	case "timing":
		pacing = replay.PacingTiming
	case "rps":
		pacing = replay.PacingRPS
	case "legacy":
		pacing = replay.PacingLegacy
	default:
		fatalf("Invalid pacing mode %q (use timing, rps, or legacy)", *pace)
	}
	if pacing == replay.PacingRPS && *rpsFlag <= 0 {
		fatalf("--rps must be a positive value when --pace rps is used")
	}

	// Parse duration
	var dur time.Duration
	if *duration != "" {
		dur, err = time.ParseDuration(*duration)
		if err != nil {
			fatalf("Invalid duration: %v", err)
		}
	}

	// Load TLS keys
	var tlsKeys []*replay.TLSKey
	if *tlsKey != "" && *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			fatalf("Load TLS key: %v", err)
		}
		tlsKeys = append(tlsKeys, &replay.TLSKey{Key: &cert})
	}

	// Parse filter flags
	filter := &replay.PacketFilter{}
	if *methods != "" {
		filter.Methods = strings.Split(strings.ToUpper(*methods), ",")
	}
	if *urlPattern != "" {
		filter.URLPatterns = strings.Split(*urlPattern, ",")
	}
	if *statusCodes != "" {
		for _, s := range strings.Split(*statusCodes, ",") {
			code, _ := strconv.Atoi(strings.TrimSpace(s))
			if code > 0 {
				filter.StatusCodes = append(filter.StatusCodes, code)
			}
		}
	}

	// Parse assertions
	var assertions []replay.Assertion
	if *assertStatus != "" {
		assertions = append(assertions, replay.Assertion{Type: "status", Value: *assertStatus})
	}
	if *assertRegex != "" {
		assertions = append(assertions, replay.Assertion{Type: "regex", Value: *assertRegex})
	}

	// Build config. DialControl is filled in only after the capture is loaded
	// and filtered: the gate must approve every destination this run can emit,
	// not just --base-url.
	config := &replay.ReplayConfig{
		RateMultiplier:            rateMultiplier,
		MaxConcurrency:            *concurrency,
		Duration:                  dur,
		Pacing:                    pacing,
		RPS:                       *rpsFlag,
		BaseURL:                   *baseURL,
		AllowOriginalDestinations: *allowOriginal,
		SkipTLSVerify:             *skipTLS,
		TLSKeys:                   tlsKeys,
		FollowRedirects:           *followRedirects,
		ValidateResponse:          *validate,
		Assertions:                assertions,
		OutputReport:              *outputJSON != "" || *outputCSV != "",
		ReportDir:                 *reportDir,
		Filter:                    filter,
	}

	// Load capture
	ext := strings.ToLower(filepath.Ext(*inputFile))
	var capture *replay.Capture

	fmt.Println("╔═══════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Sift replay — Loading capture...                   ║")
	fmt.Println("╚═══════════════════════════════════════════════════════════════╝")

	// Security notice: warn loudly when certificate verification is disabled.
	if *skipTLS {
		fmt.Println()
		fmt.Println("  ⚠  TLS certificate verification DISABLED (--skip-tls-verify).")
		fmt.Println("     Connection is vulnerable to MITM attacks — only use this")
		fmt.Println("     when replaying captures through a trusted MITM proxy or")
		fmt.Println("     against hosts with self-signed certificates you control.")
		fmt.Println()
	}

	switch ext {
	case ".har":
		fmt.Printf("  Loading HAR: %s\n", *inputFile)
		capture, err = replay.ParseHAR(*inputFile)
	case ".pcap", ".pcapng":
		fmt.Printf("  Loading PCAP: %s\n", *inputFile)
		parser := replay.NewPCAPParser(tlsKeys)
		capture, err = parser.ParseFile(*inputFile)
	default:
		fatalf("Unsupported file format: %s (use .har, .pcap, or .pcapng)", ext)
	}

	if err != nil {
		fatalf("Failed to load capture: %v", err)
	}

	fmt.Printf("  Loaded %d packets\n", len(capture.Packets))
	fmt.Printf("  Time span: %s → %s\n", capture.StartTime.Format("15:04:05"), capture.EndTime.Format("15:04:05"))
	if len(capture.Metadata) > 0 {
		for k, v := range capture.Metadata {
			fmt.Printf("  %s: %s\n", k, v)
		}
	}
	fmt.Println()

	// Apply the filter to the exact packet set the engine will emit, then
	// derive every destination from that set before any request is built.
	packets := capture.Filter(filter)
	if filterActive(filter) {
		fmt.Printf("  Filtered: %d → %d packets\n", len(capture.Packets), len(packets))
		// Override capture packets for engine
		capture.Packets = packets
	}

	targets, err := replay.Targets(config, packets)
	if err != nil {
		fatalf("Authorization: %v", err)
	}
	// One shared decision + audit record, then a non-nil socket control built
	// from the addresses the gate actually approved.
	config.DialControl = replayDialControl(targets)

	// Create engine
	numWorkers := *concurrency
	if numWorkers > len(packets) {
		numWorkers = len(packets)
	}
	if numWorkers < 1 {
		numWorkers = 1
	}

	engine := replay.NewReplayEngine(config, capture, numWorkers)

	// Run
	fmt.Println("╔═══════════════════════════════════════════════════════════════╗")
	fmt.Printf("║  REPLAYING at %.1fx speed with %d workers                    \n", rateMultiplier, numWorkers)
	fmt.Println("╚═══════════════════════════════════════════════════════════════╝")
	fmt.Printf("  Pacing: %s\n", pacing)
	fmt.Println()

	startTime := time.Now()
	result, err := engine.Run()
	if err != nil {
		fatalf("Replay failed: %v", err)
	}
	totalTime := time.Since(startTime)

	// Print results
	fmt.Println()
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("  REPLAY COMPLETE")
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Printf("  Total: %d | Succeeded: %d | Failed: %d\n", result.Replayed, result.Succeeded, result.Failed)
	fmt.Printf("  Time: %s | Packets: %d\n", totalTime.Round(time.Millisecond), result.TotalPackets)
	if result.Replayed > 0 {
		fmt.Printf("  Throughput: %.1f req/s\n", float64(result.Replayed)/totalTime.Seconds())
	}
	if len(result.Latencies) > 0 {
		fmt.Printf("  Latency: avg=%s p50=%s p95=%s p99=%s\n",
			result.AvgLatency.Round(time.Microsecond),
			result.P50Latency.Round(time.Microsecond),
			result.P95Latency.Round(time.Microsecond),
			result.P99Latency.Round(time.Microsecond),
		)
	}
	if len(result.Errors) > 0 {
		fmt.Println("  Errors:")
		for err, count := range result.Errors {
			fmt.Printf("    - %s (%d times)\n", err, count)
		}
	}
	fmt.Println("═══════════════════════════════════════════════════════════════")

	// Export JSON
	if *outputJSON != "" {
		if err := os.MkdirAll(*reportDir, 0o750); err != nil {
			fatalf("Failed to create report directory: %v", err)
		}
		jsonPath := *outputJSON
		if !strings.Contains(jsonPath, "/") {
			jsonPath = filepath.Join(*reportDir, jsonPath)
		}
		if err := result.ExportJSONToFile(jsonPath); err != nil {
			fatalf("Failed to export JSON: %v", err)
		}
		fmt.Printf("\n  JSON report: %s\n", jsonPath)
	}

	// Export CSV
	if *outputCSV != "" {
		if err := os.MkdirAll(*reportDir, 0o750); err != nil {
			fatalf("Failed to create report directory: %v", err)
		}
		csvPath := *outputCSV
		if !strings.Contains(csvPath, "/") {
			csvPath = filepath.Join(*reportDir, csvPath)
		}
		// Build the report in memory, then publish it atomically with an
		// explicit 0600 mode (matching the report directory's 0750 policy).
		// shared.Write no longer exposes a variable path to os.Create, so the
		// former #nosec G304 annotation is unnecessary here.
		var buf bytes.Buffer
		_, _ = buf.WriteString("index,latency_ms,status\n")
		for i, lat := range result.Latencies {
			_, _ = fmt.Fprintf(&buf, "%d,%.2f,ok\n", i+1, float64(lat.Microseconds())/1000.0)
		}
		if err := shared.Write(csvPath, buf.Bytes(), 0o600); err != nil {
			fatalf("Failed to write CSV: %v", err)
		}
		fmt.Printf("  CSV report: %s\n", csvPath)
	}
}

func filterActive(f *replay.PacketFilter) bool {
	if f == nil {
		return false
	}
	return len(f.Methods) > 0 || len(f.URLPatterns) > 0 || len(f.StatusCodes) > 0 ||
		len(f.Protocols) > 0 || len(f.Hosts) > 0
}

func parseRate(s string) (float64, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "x")
	s = strings.TrimSuffix(s, "X")
	val, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("parse rate %q: %w", s, err)
	}
	// flag/strconv accept "NaN" and "Inf" as floats. A non-finite multiplier
	// reaches time.Duration(float64(gap)/RateMultiplier) in the replay engine,
	// where the float-to-int conversion is platform-dependent. Reject it here.
	if math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return 0, fmt.Errorf("rate must be a finite positive number, got %q", s)
	}
	return val, nil
}
