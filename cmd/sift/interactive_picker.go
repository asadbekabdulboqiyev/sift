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

// interactivePicker presents the workspace selection menu when the binary is
// run with no arguments from a terminal.
//
// Three doors, nothing else: run a load test here (CLI), drive it from a
// browser (WEB), or manage the trust paperwork (AUTH). Everything the tool can
// do is still one `Sift <command>` away, but the first screen stays
// short enough to read.
func interactivePicker() {
	r := bufio.NewReader(os.Stdin)

	banner()
	fmt.Println()
	fmt.Println("Choose a workspace:")
	fmt.Println()
	fmt.Println("  1) CLI   — run a load test and print the report here")
	fmt.Println("  2) WEB   — open the real-time dashboard in your browser")
	fmt.Println("  3) AUTH  — certificate, authorization, audit trail, verify")
	fmt.Println("  4) TOOLS   — GitOps, AI fuzzing, SIEM webhooks")
	fmt.Println("  0) Quit")
	fmt.Println()

	choice := strings.TrimSpace(readLine(r, "Select [1-4/0]"))

	switch choice {
	case "1", "cli":
		interactiveCLI(r)
	case "2", "web", "server", "dashboard":
		interactiveDashboard(r)
	case "3", "auth", "certificate", "cert", "authorize", "audit", "verify":
		interactiveAuth(r)
	case "4", "tools", "enhance":
		interactiveTools(r)
	case "0", "q", "quit", "exit":
		fmt.Println("Bye.")
		exitProcess(0)
	default:
		fmt.Println("unknown choice; falling back to CLI mode")
		interactiveCLI(r)
	}
}

// interactiveAuth is the AUTH submenu: the small set of commands that deal
// with trust — who allowed the work, what was measured, and what proves it
// afterwards. It is a submenu so the first screen can stay at three options
// without hiding any of this.
func interactiveAuth(r *bufio.Reader) {
	for {
		fmt.Println()
		fmt.Println("AUTH — trust and paperwork:")
		fmt.Println()
		fmt.Println("  1) Certificate — issue a signed certificate, or verify one")
		fmt.Println("  2) Authorize   — register the approval the target owner gave you")
		fmt.Println("  3) Audit       — show the authorization audit trail")
		fmt.Println("  4) Verify      — check an evidence bundle or certificate file")
		fmt.Println("  0) Back")
		fmt.Println()

		switch strings.TrimSpace(readLine(r, "Select [1-4/0]")) {
		case "1", "certificate", "cert":
			interactiveCertificate(r)
			return
		case "2", "authorize":
			interactiveAuthorize(r)
			return
		case "3", "audit":
			interactiveAudit(r)
			return
		case "4", "verify":
			interactiveVerify(r)
			return
		case "0", "back", "q", "quit", "exit", "":
			interactivePicker()
			return
		default:
			fmt.Println("    unknown choice, try again")
		}
	}
}

// interactiveTools provides access to CI/CD enhancement features:
func interactiveTools(r *bufio.Reader) {
	for {
		fmt.Println()
		fmt.Println("TOOLS - enhancement features:")
		fmt.Println()
		fmt.Println("  1) GitOps Rich-Markdown  - post assessment reports to PR/issue comments")
		fmt.Println("  2) AI Fuzzing Gateway    - generate fuzzing payloads via local Ollama LLM")
		fmt.Println("  3) SIEM Telegram alerts  - send security alerts to Telegram chat")
		fmt.Println("  0) Back")
		fmt.Println()

		choice := strings.TrimSpace(readLine(r, "Select [1-4/0]"))
		switch choice {
		case "1", "github":
			fmt.Println("    GitOps: requires GITHUB_TOKEN env var set in GitHub Actions")
			fmt.Println("    Will post RichReport to PR/issue comments automatically")
		case "2", "ai":
			fmt.Println("    AI Fuzzing: ensure Ollama is running: ollama pull deepseek-coder:1.5b")
			fmt.Println("    Generates 20 fuzzing payloads for SQLi, XSS, traversal, etc.")
		case "3", "siem":
			fmt.Println("    SIEM Telegram: set BOT_TOKEN and CHATID env vars")
			fmt.Println("    Sends Markdown alerts on HTTP 500, security findings, etc.")
		case "0", "back":
			interactivePicker()
			return
		default:
			fmt.Println("    unknown choice, try again")
		}
	}
}

func runNamed(name string, args ...string) {
	os.Args = append([]string{"Sift", name}, args...)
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
	fmt.Print("Bundle or certificate JSON path: ")
	p := readLine(r, "")
	if p == "" {
		fmt.Println("error: path is required.")
		exitProcess(1)
	}
	runNamed("verify", "--bundle", p)
}

func interactiveCertificate(r *bufio.Reader) {
	fmt.Println()
	fmt.Println("Certificate — one file in, one answer out.")
	fmt.Println("  1) Issue  — turn a pentest report (JSON) into a signed certificate")
	fmt.Println("  2) Verify — check that a certificate was not edited after signing")
	fmt.Println()

	switch strings.TrimSpace(readLine(r, "Select [1/2]")) {
	case "2", "verify", "v":
		fmt.Print("Certificate JSON path: ")
		p := readLine(r, "")
		if p == "" {
			fmt.Println("error: path is required.")
			exitProcess(1)
		}
		runNamed("certificate", p)
	default:
		fmt.Print("Pentest report JSON path: ")
		from := readLine(r, "")
		if from == "" {
			fmt.Println("error: report path is required.")
			exitProcess(1)
		}
		fmt.Println("Writing cert.json, cert.html and cert.pdf next to the report.")
		runNamed("certificate", from)
	}
}

func interactiveAuthorize(r *bufio.Reader) {
	fmt.Print("Host or CIDR pattern: ")
	pattern := readLine(r, "")
	if pattern == "" {
		fmt.Println("error: pattern is required.")
		exitProcess(1)
	}
	fmt.Print("Approver name: ")
	approver := readLine(r, "operator")
	fmt.Print("Ticket id: ")
	ticket := readLine(r, "TICKET-001")
	runNamed("authorize", "--add", "--pattern", pattern, "--approver", approver, "--ticket", ticket)
}

func interactiveAudit(r *bufio.Reader) {
	runNamed("audit")
}

// interactiveDashboard starts the real-time Web Server dashboard. It builds a
// default scenario from the answered settings, launches the dashboard server
// and the real engine; the user drives it from the browser.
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
	runWithDashboard(sc, listen, "./reports", dashboard.AuthOptions{})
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
