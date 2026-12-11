package main

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// interactive_flow.go - the wizard flow: the questions, in order, with
// their defaults and notes.

// ── Wizard flow methods ───────────────────────────────────────────────────

func (w *wizard) askTargetURL(def lastRun) (string, error) {
	note := ""
	urlDef := ""
	if def.URL != "" {
		urlDef = def.URL
		note = "enter reuses your last target"
	}
	for {
		rawURL, err := w.ask("Target URL", urlDef, note)
		if err != nil {
			return "", err
		}
		target, nerr := normalizeTargetURL(rawURL)
		if nerr != nil {
			w.errorf("%v", nerr)
			continue
		}
		return target, nil
	}
}

func (w *wizard) askSetupMode() (setupMode, error) {
	w.printf("%s\n", w.paint(ansiBold, "Setup mode"))
	w.printf("  %s) %-8s %s%s\n", "1", w.paint(ansiGreen, "guided"), w.paint(ansiDim, "just give a URL — everything else auto-tuned"), w.paint(ansiCyan, "  ← recommended"))
	w.printf("  %s) %-8s %s\n", "2", w.paint(ansiGreen, "expert"), w.paint(ansiDim, "control every option yourself"))
	w.printf("  %s) %-8s %s\n", "3", w.paint(ansiRed, "beast"), w.paint(ansiDim, "maximum aggression — all limits pushed"))

	for {
		sel, err := w.ask("Select mode", "1", "recommended")
		if err != nil {
			return modeGuided, err
		}
		mode, perr := parseModeChoice(sel)
		if perr != nil {
			w.errorf("%v", perr)
			continue
		}
		return mode, nil
	}
}

func (w *wizard) askLoadProfile() (string, error) {
	w.printf("%s\n", w.paint(ansiBold, "Load profile"))
	for _, opt := range profileOptions {
		rec := ""
		if opt.name == config.ProfileSteady {
			rec = w.paint(ansiCyan, "  ← recommended")
		}
		w.printf("  %s) %-12s %s%s\n", opt.key, w.paint(ansiGreen, opt.name), w.paint(ansiDim, opt.desc), rec)
	}
	for {
		sel, err := w.ask("Select profile", "1", "recommended")
		if err != nil {
			return "", err
		}
		profile, perr := parseProfileChoice(sel)
		if perr != nil {
			w.errorf("%v", perr)
			continue
		}
		return profile, nil
	}
}

func (w *wizard) expertFlow(ans *wizardAnswers) error {
	method, err := w.ask("HTTP method", "GET", "recommended")
	if err != nil {
		return err
	}
	ans.method = strings.ToUpper(method)

	if ans.method != "GET" {
		body, err := w.ask("Request body", "", "")
		if err != nil {
			return err
		}
		ans.data = body
	}

	w.printf("%s\n", w.paint(ansiBold, "Request headers (Key=Value, empty line to finish)"))
	for {
		line, err := w.readLine("  > ")
		if err != nil {
			return err
		}
		if line == "" {
			break
		}
		if err := ans.headers.Set(line); err != nil {
			w.errorf("%v", err)
		}
	}

	users, err := w.askInt("Virtual users", 10, 1, maxTotalUsers, "recommended")
	if err != nil {
		return err
	}
	ans.users = users

	duration, err := w.askInt("Duration in seconds", 30, 1, maxDurationSecs, "recommended")
	if err != nil {
		return err
	}
	ans.duration = duration

	profile, err := w.askLoadProfile()
	if err != nil {
		return err
	}
	ans.profile = profile

	switch ans.profile {
	case config.ProfileLinearRamp:
		ramp, err := w.askInt("Ramp-up in seconds", duration/2, 0, 0, "auto")
		if err != nil {
			return err
		}
		ans.rampUp = ramp
	case config.ProfileSpike:
		burstDefault := users * 10
		if burstDefault < 0 || burstDefault > suggestedBurst {
			burstDefault = suggestedBurst
		}
		spikeUsers, err := w.askInt("Burst users", burstDefault, 1, maxTotalUsers, "auto")
		if err != nil {
			return err
		}
		ans.spikeUsers = spikeUsers
		warmup, err := w.askInt("Baseline warmup in seconds", 5, 0, maxDurationSecs, "auto")
		if err != nil {
			return err
		}
		ans.spikeWarmup = warmup
		hold, err := w.askInt("Burst hold in seconds", duration, 1, maxDurationSecs, "auto")
		if err != nil {
			return err
		}
		ans.spikeHold = hold
	case config.ProfileWave:
		period, err := w.askInt("Oscillation period in seconds", 0, 0, 0, "auto")
		if err != nil {
			return err
		}
		ans.wavePeriod = period
	}

	rps, err := w.askInt("RPS cap (0 = unlimited)", 0, 0, 0, "recommended")
	if err != nil {
		return err
	}
	ans.rps = rps

	timeout, err := w.askInt("Per-request timeout in seconds", 5, 1, maxTimeoutSecs, "recommended")
	if err != nil {
		return err
	}
	ans.timeout = timeout

	keepAlive, err := w.askBool("Reuse connections (keep-alive)", true, "recommended")
	if err != nil {
		return err
	}
	ans.keepAlive = keepAlive

	capN, err := w.askInt("Capture responses for debugging (0 = off)", 0, 0, maxCaptureEntries, "debug")
	if err != nil {
		return err
	}
	ans.capture = capN

	gateBurst, err := w.askBool("Gate burst — simultaneous race shot", false, "advanced")
	if err != nil {
		return err
	}
	ans.gate = gateBurst

	name, err := w.ask("Test name", defaultTestName(ans.url), "")
	if err != nil {
		return err
	}
	ans.name = name
	return nil
}

func (w *wizard) renderSummary(ans *wizardAnswers, mode setupMode) {
	w.printf("\n%s\n", w.paint(ansiBold, "Summary"))
	setup := "expert"
	tunedFor := ""
	switch mode {
	case modeGuided:
		setup = "guided (auto-tuned)"
		tunedFor = "a public API (polite limits)"
		u, err := url.Parse(ans.url)
		if err == nil && isLocalHost(u.Hostname()) {
			tunedFor = "local development (full power)"
		}
	case modeBeast:
		setup = "BEAST (maximum aggression)"
	}
	rows := [][2]string{
		{"Setup", setup},
		{"Target", ans.url},
		{"Method", ans.method},
		{"Profile", ans.profile},
		{"Users", strconv.Itoa(ans.users)},
		{"Duration", strconv.Itoa(ans.duration) + "s"},
	}
	switch ans.profile {
	case config.ProfileLinearRamp:
		rows = append(rows, [2]string{"Ramp-up", strconv.Itoa(ans.rampUp) + "s"})
	case config.ProfileSpike:
		rows = append(rows,
			[2]string{"Burst users", strconv.Itoa(ans.spikeUsers)},
			[2]string{"Spike window", fmt.Sprintf("%ds warmup + %ds hold", ans.spikeWarmup, ans.spikeHold)},
		)
	case config.ProfileWave:
		period := "auto"
		if ans.wavePeriod > 0 {
			period = strconv.Itoa(ans.wavePeriod) + "s"
		}
		rows = append(rows, [2]string{"Wave period", period})
	}
	rows = append(rows,
		[2]string{"RPS cap", rpsLabel(ans.rps)},
		[2]string{"Timeout", strconv.Itoa(ans.timeout) + "s"},
		[2]string{"Keep-alive", yesNo(ans.keepAlive)},
		[2]string{"Name", ans.name},
	)
	for _, row := range rows {
		w.printf("  %-*s %s\n", 14, w.paint(ansiDim, row[0]), row[1])
	}
	if mode == modeGuided {
		w.printf("\n%s\n", w.paint(ansiDim, "Settings chosen automatically for "+tunedFor+"."))
		w.printf("%s\n", w.paint(ansiDim, "Want full control? Re-run and pick 'expert'."))
	}
	if mode == modeBeast {
		w.printf("\n%s\n", w.paint(ansiRed, "⚠  BEAST MODE: maximum load generation."))
		w.printf("%s\n", w.paint(ansiRed, "   Run ONLY against systems you own or have written permission to test."))
	}
}

// runWizard launches the full guided setup wizard and returns the user's
// chosen test parameters.
func runWizard(in io.Reader, out io.Writer, color bool) (*wizardAnswers, error) {
	w := newWizard(in, out, color)

	w.printf("\n%s\n", w.paint(ansiBold+ansiCyan, "⚡ Sift — Interactive Setup"))
	w.printf("%s\n", w.paint(ansiDim, "Press Enter to accept [recommended]. Ctrl+C to cancel."))
	w.printf("%s\n\n", w.paint(ansiDim, "Only test systems you own or have permission to test."))

	last := loadLastRun()

	mode, err := w.askSetupMode()
	if err != nil {
		return nil, err
	}

	var ans wizardAnswers
	ans.headers = headerFlags{}

	ans.url, err = w.askTargetURL(last)
	if err != nil {
		return nil, err
	}

	switch mode {
	case modeGuided:
		ans = autoTune(ans.url)
		ans.headers = headerFlags{}
		ans.name = defaultTestName(ans.url)
	case modeBeast:
		ans = autoTuneBeast(ans.url)
		ans.name = "beast-" + defaultTestName(ans.url)
	default:
		if err := w.expertFlow(&ans); err != nil {
			return nil, err
		}
	}

	w.renderSummary(&ans, mode)

	confirmDef := true
	confirmNote := "recommended"
	if mode == modeBeast {
		confirmDef = false
		confirmNote = "type y deliberately — this is maximum load"
	}
	confirmed, err := w.askBool("\nStart test", confirmDef, confirmNote)
	if err != nil {
		return nil, err
	}
	if !confirmed {
		return nil, errCanceled
	}

	saveLastRun(lastRun{Name: ans.name, URL: ans.url})
	return &ans, nil
}
