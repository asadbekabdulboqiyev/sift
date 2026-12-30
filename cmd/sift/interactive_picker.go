package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/dashboard"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// interactive_picker.go - the arrow-key picker and its display helpers.

// ── Display helpers ───────────────────────────────────────────────────────

func rpsLabel(rps int) string {
	if rps == 0 {
		return "unlimited"
	}
	return strconv.Itoa(rps)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ── Interactive picker (LOCAL PRIMARY) ────────────────────────────────────

func openBrowser(u string) {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", u) // #nosec G204 -- URL is application-generated and restricted to http(s).
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", u) // #nosec G204 -- URL is application-generated and restricted to http(s).
	default:
		cmd = exec.Command("open", u) // #nosec G204 -- URL is application-generated and restricted to http(s).
	}
	_ = cmd.Start()
}

// interactivePicker presents the guided menu when the binary is run with no
// arguments from a terminal.
//
// Five doors: the zero-config audit, the CISO console, the deception gateway,
// the universal verifier and the pre-flight doctor. Everything else stays one
// `Sift <command>` away (the old load-test CLI remains reachable by typing
// "cli").
func interactivePicker() {
	r := bufio.NewReader(os.Stdin)

	banner()
	fmt.Println()
	fmt.Println("Guided menu:")
	fmt.Println()
	fmt.Println("  1) Zero-Config Audit        - audit a target with safe defaults")
	fmt.Println("  2) Launch CISO Web Console  - real-time dashboard in your browser")
	fmt.Println("  3) Start Gluttony Shield    - inline deception gateway")
	fmt.Println("  4) Verify Certificate/Audit - certificate, PDF, VC, PEM or audit log")
	fmt.Println("  5) Run Pre-Flight Doctor    - check the environment")
	fmt.Println("  0) Quit")
	fmt.Println()

	switch strings.TrimSpace(readLine(r, "Select [1-5/0]")) {
	case "1", "audit":
		interactiveZeroConfigAudit(r)
	case "2", "web", "server", "dashboard", "ui":
		interactiveDashboard(r)
	case "3", "shield":
		interactiveGluttonyShield(r)
	case "4", "verify", "auth", "certificate", "cert":
		interactiveVerify(r)
	case "5", "doctor":
		runNamed("doctor")
	case "cli", "run", "wizard":
		interactiveCLI(r)
	case "0", "q", "quit", "exit":
		fmt.Println("Bye.")
		exitProcess(0)
	default:
		fmt.Println("unknown choice; enter 1-5 or 0")
	}
}

// interactiveZeroConfigAudit asks at most one question and runs the audit
// autopilot with safe defaults.
func interactiveZeroConfigAudit(r *bufio.Reader) {
	fmt.Print("Target URL [http://127.0.0.1:8080]: ")
	target := strings.TrimSpace(readLine(r, ""))
	if target == "" {
		target = "http://127.0.0.1:8080"
	}
	runNamed("audit", target)
}

// interactiveGluttonyShield starts the inline gateway in deception mode.
func interactiveGluttonyShield(r *bufio.Reader) {
	fmt.Print("Upstream URL [http://127.0.0.1:8080]: ")
	upstream := strings.TrimSpace(readLine(r, ""))
	if upstream == "" {
		upstream = "http://127.0.0.1:8080"
	}
	fmt.Print("Listen address [127.0.0.1:8443]: ")
	listen := strings.TrimSpace(readLine(r, ""))
	if listen == "" {
		listen = "127.0.0.1:8443"
	}
	os.Args = []string{"Sift", "shield", "--upstream", upstream, "--listen", listen, "--gluttony"}
	cmdShield()
}

func runNamed(name string, args ...string) {
	argv := []string{"Sift", name}
	// Interactive menu is a local convenience flow; do not block on trust pinning.
	if name == "verify" {
		argv = append(argv, "--allow-unpinned")
	}
	os.Args = append(argv, args...)
	switch name {
	case "pentest":
		cmdPentest()
	case "scan":
		cmdScan()
	case "verify":
		cmdVerify()
	case "certificate":
		cmdCertificate()
	case "authorize":
		cmdAuthorize()
	case "audit":
		cmdAudit()
	case "doctor":
		cmdDoctor()
	case "fuzz":
		cmdFuzz()
	case "dirbust":
		cmdDirBust()
	case "sslscan":
		cmdSSLScan()
	case "portscan":
		cmdPortScan()
	case "jwt":
		cmdJWT()
	case "graphql":
		cmdGraphQL()
	case "websocket":
		cmdWebSocket()
	case "crawl":
		cmdCrawl()
	case "subdomain":
		cmdSubdomain()
	default:
		fmt.Printf("no interactive handler for %q\n", name)
	}
}

func interactiveVerify(r *bufio.Reader) {
	fmt.Print("Certificate, PDF, VC, PEM, audit log or bundle path: ")
	p := strings.TrimSpace(readLine(r, ""))
	if p == "" {
		fmt.Println("error: path is required.")
		exitProcess(1)
	}
	runNamed("verify", p)
}

func interactiveDashboard(r *bufio.Reader) {
	last := loadLastRun()
	url := strings.TrimSpace(last.URL)
	if url == "" {
		url = "http://localhost:8080/health"
	}
	users := last.VUsers
	if users == 0 {
		users = 10
	}
	duration := last.Duration
	if duration == 0 {
		duration = 30
	}
	listen := "127.0.0.1:8888"

	sc, err := quickScenario("interactive", url, "GET", "", headerFlags{},
		"steady", users, duration, 0, 0, 0, 0, 0, 0, 0, 5, true)
	if err != nil {
		fatal(err)
	}

	openBrowser("http://" + listen)
	fmt.Printf("\nWeb Server dashboard: http://%s — already open in your browser. Press Start to run.\n\n", listen)
	runWithDashboard(sc, listen, "./reports", dashboard.AuthOptions{}, dashboard.ModeBanking, true)
}

// interactiveCLI gathers settings on the command line, then runs the real load
// engine and prints the terminal report.
func interactiveCLI(r *bufio.Reader) {
	fmt.Println()
	fmt.Println("Load test configuration (CLI mode):")
	fmt.Println()

	url := readLine(r, "Target URL (e.g. https://api.example.com)")
	if url == "" {
		fmt.Println("error: target URL is required.")
		exitProcess(1)
	}
	users := readInt(r, "Virtual users", 10)
	duration := readInt(r, "Duration (seconds)", 30)

	fmt.Println("\nRunning load test...")

	sc, err := quickScenario("interactive", url, "GET", "", headerFlags{},
		"steady", users, duration, 0, 0, 0, 0, 0, 0, 0, 5, true)
	if err != nil {
		fatal(err)
	}

	enforceAuthz(authz.OpLoadTest, scenarioTargets(sc), os.Args, gateOptions{})

	eng, err := engine.New(sc)
	if err != nil {
		fatal(err)
	}

	progress := engine.NewProgressTracker(
		time.Duration(sc.Profile.TotalDuration())*time.Second,
		sc.Profile.Users,
	)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tr, err := eng.Run(ctx, engine.RunOptions{Out: os.Stderr, Progress: progress})
	if err != nil {
		fatal(err)
	}
	if progress != nil {
		progress.Finish()
	}

	rpt := report.Build(tr, sc)
	rpt.Render(os.Stdout)

	jp, err := rpt.SaveJSON("./reports")
	if err == nil {
		tp, _ := rpt.SaveTXT("./reports")
		fmt.Fprintf(os.Stderr, "\nReports written:\n  %s\n", jp)
		if tp != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", tp)
		}
	}
}

// interactiveWizard launches the full guided setup wizard (from origin/main),
// then executes the resulting test scenario in CLI mode. This bridges the
// wizard's richer interactive experience into the local primary run flow.
func interactiveWizard(r *bufio.Reader) {
	fmt.Println()
	fmt.Println("Launch the guided setup wizard:")
	fmt.Println()

	ans, err := runWizard(r, os.Stderr, stdoutIsColorable())
	if err != nil {
		if errors.Is(err, errCanceled) {
			fmt.Fprintln(os.Stderr, "Setup canceled.")
			return
		}
		fatal(err)
	}

	fmt.Println("\nRunning load test...")

	sc, err := quickScenario(ans.name, ans.url, ans.method, ans.data, ans.headers,
		ans.profile, ans.users, ans.duration, ans.rampUp, ans.spikeUsers, ans.spikeWarmup,
		ans.spikeHold, ans.wavePeriod, ans.rps, 0, ans.timeout, ans.keepAlive)
	if err != nil {
		fatal(err)
	}

	if ans.gate {
		sc.Profile.Gate = true
	}

	// The interactive wizard is another way to start a load test, so it goes
	// through the same authorization gate as `Sift run`.
	enforceAuthz(authz.OpLoadTest, scenarioTargets(sc), os.Args, gateOptions{})

	fmt.Fprintln(os.Stderr, "WARNING: Sift is a load testing tool. Only run it against systems you own or")
	fmt.Fprintln(os.Stderr, "have explicit written permission to test. Unauthorized load floods are illegal (DDoS).")

	warnLowFileLimit(sc.Profile)

	eng, err := engine.New(sc)
	if err != nil {
		fatal(err)
	}

	progress := engine.NewProgressTracker(
		time.Duration(sc.Profile.TotalDuration())*time.Second,
		sc.Profile.Users,
	)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tr, err := eng.Run(ctx, engine.RunOptions{Out: os.Stderr, Progress: progress})
	if err != nil {
		fatal(err)
	}
	if progress != nil {
		progress.Finish()
	}

	rpt := report.Build(tr, sc)
	rpt.Render(os.Stdout)

	jp, err := rpt.SaveJSON("./reports")
	if err == nil {
		tp, _ := rpt.SaveTXT("./reports")
		fmt.Fprintf(os.Stderr, "\nReports written:\n  %s\n", jp)
		if tp != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", tp)
		}
	}
}
