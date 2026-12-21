package main

// cmd_watchdog.go - `Sift watchdog`: supervise one child process on top of the
// internal/support Supervisor state machine.
//
//	watchdog --target-cmd sift-dashboard --args "--listen" --args "127.0.0.1:8899" \
//	         --health-url http://127.0.0.1:8899/healthz --webhook https://hooks.example/sift
//
// Signals are forwarded (SIGINT/SIGTERM stop the child cleanly), the
// pre-restart FlushHook fsyncs the audit trail, and every recovery decision is
// written as a structured JSON event to the audit log, the webhook and stderr.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/support"
)

// childRunner is the process abstraction the loop drives (tests fake it).
type childRunner interface {
	Name() string
	Start() error
	Alive() bool
	Stop() error
}

func cmdWatchdog() {
	var (
		targetCmd  string
		targetArgs stringListFlags
		healthURL  string
		webhook    string
		auditPath  string
		minBackoff time.Duration
		maxBackoff time.Duration
		maxRestart int
		heartbeat  time.Duration
		tick       time.Duration
		once       bool
	)
	fs := flag.NewFlagSet("watchdog", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&targetCmd, "target-cmd", "", "binary to supervise (required)")
	fs.Var(&targetArgs, "args", "argument for the child (repeatable)")
	fs.StringVar(&healthURL, "health-url", "", "HTTP health endpoint; a 2xx refreshes the heartbeat")
	fs.StringVar(&webhook, "webhook", "", "POST structured recovery JSON here (Slack/Telegram/generic)")
	fs.StringVar(&auditPath, "audit-log", filepath.Join(authz.ConfigHome(), "watchdog-events.jsonl"), "structured recovery event log")
	fs.DurationVar(&minBackoff, "min-backoff", time.Second, "first restart delay")
	fs.DurationVar(&maxBackoff, "max-backoff", time.Minute, "restart delay ceiling")
	fs.IntVar(&maxRestart, "max-restarts", 5, "restarts before giving up")
	fs.DurationVar(&heartbeat, "heartbeat-timeout", 15*time.Second, "heartbeat age that counts as unhealthy")
	fs.DurationVar(&tick, "interval", time.Second, "observation interval")
	fs.BoolVar(&once, "once", false, "one observation round, then stop (tests/CI)")
	if err := fs.Parse(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "Usage: Sift watchdog --target-cmd <binary> [--args ...] [--health-url URL] [--webhook URL]")
			fs.PrintDefaults()
			return
		}
		fatal(fmt.Errorf("watchdog: %w", err))
	}
	if strings.TrimSpace(targetCmd) == "" {
		fmt.Fprintln(os.Stderr, "Usage: Sift watchdog --target-cmd <binary> [--args ...] [--health-url URL] [--webhook URL]")
		exitProcess(2)
	}
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		fatal(fmt.Errorf("watchdog: %w", err))
	}

	sup := support.NewSupervisor(support.Policy{
		MinBackoff: minBackoff, MaxBackoff: maxBackoff,
		MaxRestarts: maxRestart, HeartbeatTimeout: heartbeat,
	}, time.Now)
	sup.SetFlushHook(watchdogFlushHook(auditPath))

	child := &execChildRunner{
		name: filepath.Base(targetCmd), binary: targetCmd, args: targetArgs,
		stdout: os.Stderr, stderr: os.Stderr,
	}
	emit := func(ev support.RecoveryEvent) {
		if err := appendRecoveryEvent(auditPath, ev); err != nil {
			fmt.Fprintln(os.Stderr, "watchdog: audit:", err)
		}
		if err := dispatchRecoveryWebhook(context.Background(), webhook, ev); err != nil {
			fmt.Fprintln(os.Stderr, "watchdog: webhook:", err)
		}
		raw, _ := json.Marshal(ev)
		fmt.Fprintln(os.Stderr, string(raw))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "watchdog: supervising %s (backoff %s..%s, max %d restarts, health %q)\n",
		child.Name(), minBackoff, maxBackoff, maxRestart, healthURL)
	if err := watchdogLoop(ctx, sup, child, healthCheck(healthURL, 2*time.Second), emit, tick, once); err != nil {
		fatal(err)
	}
}

// watchdogLoop starts the child and observes it once per tick.
func watchdogLoop(ctx context.Context, sup *support.Supervisor, child childRunner,
	health func(context.Context) bool, emit func(support.RecoveryEvent), tick time.Duration, once bool) error {
	if tick <= 0 {
		tick = time.Second
	}
	if err := child.Start(); err != nil {
		return fmt.Errorf("watchdog: start %s: %w", child.Name(), err)
	}
	lastBeat := time.Now()
	for {
		select {
		case <-ctx.Done():
			return child.Stop()
		case <-time.After(tick):
		}
		if health != nil && health(ctx) {
			lastBeat = time.Now()
		}
		ev := sup.Observe(child.Name(), child.Alive(), lastBeat)
		switch ev.Action {
		case "restart":
			_ = child.Stop()
			emit(ev)
			if err := child.Start(); err != nil {
				return fmt.Errorf("watchdog: restart %s: %w", child.Name(), err)
			}
			lastBeat = time.Now()
		case "give-up":
			_ = child.Stop()
			emit(ev)
			return fmt.Errorf("watchdog: %s exhausted its restart budget", child.Name())
		case "flush-failed":
			emit(ev)
		}
		if once {
			return child.Stop()
		}
	}
}

// healthCheck probes an HTTP endpoint; nil when no URL is configured.
func healthCheck(rawURL string, timeout time.Duration) func(context.Context) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	client := &http.Client{Timeout: timeout}
	return func(ctx context.Context) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode >= 200 && resp.StatusCode < 300
	}
}

// watchdogFlushHook fsyncs the audit trail (and writes the flush marker)
// before a restart, so a crash loop never loses the evidence.
func watchdogFlushHook(auditPath string) support.FlushHook {
	return func(name string) error {
		if strings.TrimSpace(auditPath) == "" {
			return nil
		}
		f, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- fixed SIFT_HOME path
		if err != nil {
			return err
		}
		_, werr := fmt.Fprintf(f, "{\"at\":%q,\"kind\":\"watchdog-flush\",\"process\":%q}\n",
			time.Now().UTC().Format(time.RFC3339), name)
		serr := f.Sync()
		return errors.Join(werr, serr, f.Close())
	}
}

// appendRecoveryEvent writes one JSON line to the audit log.
func appendRecoveryEvent(path string, ev support.RecoveryEvent) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- fixed SIFT_HOME path
	if err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		_ = f.Close()
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	return errors.Join(werr, f.Close())
}

// dispatchRecoveryWebhook posts the structured event (with a human "text"
// field so Slack and friends render it) to the configured URL.
func dispatchRecoveryWebhook(ctx context.Context, rawURL string, ev support.RecoveryEvent) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	payload, err := json.Marshal(map[string]any{
		"text":  fmt.Sprintf("Sift watchdog: %s %s (%s)", ev.Process, ev.Action, ev.Reason),
		"event": ev,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// execChildRunner is the real child process.
type execChildRunner struct {
	name, binary   string
	args           []string
	stdout, stderr io.Writer

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

func (e *execChildRunner) Name() string { return e.name }

func (e *execChildRunner) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cmd := exec.Command(e.binary, e.args...) // #nosec G204 -- the operator names the supervised binary
	cmd.Stdout, cmd.Stderr = e.stdout, e.stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	e.cmd = cmd
	e.done = make(chan struct{})
	done := e.done
	go func() { _ = cmd.Wait(); close(done) }()
	return nil
}

func (e *execChildRunner) Alive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cmd == nil || e.done == nil {
		return false
	}
	select {
	case <-e.done:
		return false
	default:
		return true
	}
}

func (e *execChildRunner) Stop() error {
	e.mu.Lock()
	cmd, done := e.cmd, e.done
	e.mu.Unlock()
	if cmd == nil || cmd.Process == nil || done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	default:
	}
	_ = cmd.Process.Signal(os.Interrupt)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	return nil
}
