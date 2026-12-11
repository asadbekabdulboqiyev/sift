package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// ── ANSI color codes ──────────────────────────────────────────────────────

const (
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
	ansiRed   = "\x1b[31m"
	ansiGreen = "\x1b[32m"
	ansiCyan  = "\x1b[36m"
	ansiReset = "\x1b[0m"
)

// ── Wizard errors ─────────────────────────────────────────────────────────

var errCanceled = errors.New("setup canceled")

// ── Wizard tuning constants ───────────────────────────────────────────────

const (
	maxTotalUsers     = 100_000
	maxDurationSecs   = 7 * 24 * 60 * 60
	maxTimeoutSecs    = 300
	maxCaptureEntries = 100
	suggestedBurst    = 100_000
	politePublicRPS   = 50
	guidedLocalUsers  = 50
	guidedLocalDur    = 15
	guidedRemoteUsers = 25
	guidedRemoteDur   = 30
)

// ── Wizard types ──────────────────────────────────────────────────────────

type profileOption struct {
	key  string
	name string
	desc string
}

var profileOptions = []profileOption{
	{"1", config.ProfileSteady, "constant load for the whole run"},
	{"2", config.ProfileSoak, "steady load for long endurance runs"},
	{"3", config.ProfileLinearRamp, "grow linearly from low to peak load"},
	{"4", config.ProfileSpike, "sudden burst after a short baseline"},
	{"5", config.ProfileWave, "sinusoidal oscillation, mimics daily traffic"},
}

type wizardAnswers struct {
	name        string
	url         string
	method      string
	data        string
	headers     headerFlags
	profile     string
	users       int
	duration    int
	rampUp      int
	spikeUsers  int
	spikeWarmup int
	spikeHold   int
	wavePeriod  int
	rps         int
	timeout     int
	keepAlive   bool
	capture     int
	gate        bool
}

type lastRun struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	VUsers   int    `json:"v_users,omitempty"`
	Duration int    `json:"duration,omitempty"`
}

var historyFilePath = defaultHistoryPath

// ── Wizard persistence helpers ────────────────────────────────────────────

func defaultHistoryPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "Sift", "last-run.json")
}

func loadLastRun() lastRun {
	path := historyFilePath()
	if path == "" {
		return lastRun{}
	}
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is the application-managed history file in user config dir
	if err != nil {
		return lastRun{}
	}
	var r lastRun
	if json.Unmarshal(data, &r) != nil {
		return lastRun{}
	}
	return r
}

func saveLastRun(r lastRun) {
	path := historyFilePath()
	if path == "" || r.URL == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

// ── Wizard struct and constructor ─────────────────────────────────────────

type wizard struct {
	in    *bufio.Reader
	out   io.Writer
	color bool
}

func newWizard(in io.Reader, out io.Writer, color bool) *wizard {
	return &wizard{in: bufio.NewReader(in), out: out, color: color}
}

// ── Wizard output helpers ─────────────────────────────────────────────────

func (w *wizard) paint(code, s string) string {
	if !w.color {
		return s
	}
	return code + s + ansiReset
}

func (w *wizard) printf(format string, a ...any) {
	_, _ = fmt.Fprintf(w.out, format, a...)
}

func (w *wizard) errorf(format string, a ...any) {
	w.printf("%s\n", w.paint(ansiRed, "  ✗ "+fmt.Sprintf(format, a...)))
}

func joinNote(note string) string {
	if note == "" {
		return ""
	}
	return " (" + note + ")"
}

// ── Wizard input helpers ──────────────────────────────────────────────────

func (w *wizard) ask(prompt, def, note string) (string, error) {
	label := w.paint(ansiBold, prompt)
	if def != "" {
		label += " " + w.paint(ansiDim, "["+def+"]")
	}
	if note != "" {
		label += w.paint(ansiDim+ansiCyan, joinNote(note))
	}
	w.printf("%s: ", label)

	line, rerr := w.in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return "", errCanceled
			}
			return "", fmt.Errorf("read input: %w", rerr)
		}
		return def, nil
	}
	return line, nil
}

func (w *wizard) readLine(prompt string) (string, error) {
	w.printf("%s", w.paint(ansiDim, prompt))
	line, rerr := w.in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" && rerr != nil && !errors.Is(rerr, io.EOF) {
		return "", fmt.Errorf("read input: %w", rerr)
	}
	return line, nil
}

func (w *wizard) askInt(prompt string, def, min, max int, note string) (int, error) {
	for {
		raw, err := w.ask(prompt, strconv.Itoa(def), note)
		if err != nil {
			return 0, err
		}
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < min || (max > 0 && n > max) {
			w.errorf("enter a number between %d and %s", min, limitLabel(max))
			continue
		}
		return n, nil
	}
}

func limitLabel(max int) string {
	if max > 0 {
		return strconv.Itoa(max)
	}
	return "unbounded"
}

func (w *wizard) askBool(prompt string, def bool, note string) (bool, error) {
	hint := "Y/n"
	if !def {
		hint = "y/N"
	}
	for {
		raw, err := w.ask(prompt, hint, note)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(raw) {
		case strings.ToLower(hint):
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			w.errorf("answer y or n")
		}
	}
}

// ── URL / name helpers ────────────────────────────────────────────────────

func normalizeTargetURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("target URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", raw)
	}
	return raw, nil
}

func defaultTestName(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "quick-test"
	}
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(u.Hostname()) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		return "quick-test"
	}
	return name
}

// ── Profile / mode choice parsers ─────────────────────────────────────────

func parseProfileChoice(sel string) (string, error) {
	sel = strings.ToLower(strings.TrimSpace(sel))
	if sel == "" {
		return config.ProfileSteady, nil
	}
	for _, opt := range profileOptions {
		if sel == opt.key || sel == opt.name {
			return opt.name, nil
		}
	}
	return "", fmt.Errorf("unknown profile %q (enter 1-5 or a profile name)", sel)
}

type setupMode int

const (
	modeGuided setupMode = iota
	modeExpert
	modeBeast
)

func parseModeChoice(sel string) (setupMode, error) {
	sel = strings.ToLower(strings.TrimSpace(sel))
	switch sel {
	case "", "1", "guided":
		return modeGuided, nil
	case "2", "expert":
		return modeExpert, nil
	case "3", "beast":
		return modeBeast, nil
	default:
		return modeGuided, fmt.Errorf("unknown mode %q (enter 1-3)", sel)
	}
}

func isLocalHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}

// ── Auto-tune presets ─────────────────────────────────────────────────────

func autoTune(target string) wizardAnswers {
	u, err := url.Parse(target)
	host := ""
	if err == nil {
		host = u.Hostname()
	}
	ans := wizardAnswers{
		url:       target,
		method:    "GET",
		headers:   headerFlags{},
		profile:   config.ProfileSteady,
		users:     guidedRemoteUsers,
		duration:  guidedRemoteDur,
		timeout:   10,
		keepAlive: true,
		rps:       politePublicRPS,
	}
	if isLocalHost(host) {
		ans.users = guidedLocalUsers
		ans.duration = guidedLocalDur
		ans.timeout = 5
		ans.rps = 0
	}
	return ans
}

func autoTuneBeast(target string) wizardAnswers {
	return wizardAnswers{
		url:       target,
		method:    "GET",
		headers:   headerFlags{},
		profile:   config.ProfileLinearRamp,
		users:     maxTotalUsers,
		duration:  300,
		rampUp:    240,
		timeout:   3,
		keepAlive: true,
		rps:       0,
	}
}

// ── Terminal detection ────────────────────────────────────────────────────

// isInteractiveTerminal reports whether stdin is a TTY (interactive user)
// as opposed to piped/redirected input (scripts, CI).
func isInteractiveTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// stdinIsTerminal is an alias for isInteractiveTerminal kept for backward
// compatibility with callers that use the origin/main naming.
func stdinIsTerminal() bool {
	return isInteractiveTerminal()
}

func stdoutIsColorable() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
