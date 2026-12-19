package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/guardproxy"
	"github.com/asadbekabdulboqiyev/sift/internal/shield"
	"github.com/asadbekabdulboqiyev/sift/internal/siem"
)

func cmdShield() {
	fs := flag.NewFlagSet("shield", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	listen := fs.String("listen", "127.0.0.1:8443", "listen address")
	upstream := fs.String("upstream", "", "upstream base URL (required, http/https)")
	auditPath := fs.String("audit", authz.DefaultAuditPath(), "hash-chained audit log path (empty disables)")
	siemWebhook := fs.String("siem-webhook", "", "SIEM webhook URL (optional)")
	statusPath := fs.String("status", filepath.Join(authz.ConfigHome(), "shield-status.json"), "status JSON path")
	burstThreshold := fs.Int("burst-threshold", 4, "max spend-path requests per burst window before blocking")
	burstWindow := fs.Duration("burst-window", 250*time.Millisecond, "burst window duration")
	maxBody := fs.Int64("max-body", 1<<20, "max request body bytes to inspect")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			shieldUsage(os.Stdout)
			return
		}
		fmt.Fprintln(os.Stderr, "shield:", err)
		shieldUsage(os.Stderr)
		exitProcess(2)
	}

	rawUpstream := strings.TrimSpace(*upstream)
	if rawUpstream == "" {
		fmt.Fprintln(os.Stderr, "shield: --upstream is required")
		shieldUsage(os.Stderr)
		exitProcess(2)
	}
	u, err := url.Parse(rawUpstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		fmt.Fprintln(os.Stderr, "shield: --upstream must be a valid http/https URL")
		exitProcess(2)
	}

	// Guarded upstream transport. nil control => direct behavior per WrapTransport contract.
	baseTransport := &http.Transport{
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	guardedTransport, guardCloser, err := guardproxy.WrapTransport(baseTransport, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shield:", err)
		exitProcess(1)
	}
	defer func() { _ = guardCloser.Close() }()
	upstreamClient := &http.Client{Transport: guardedTransport}

	cfg := shield.Config{
		Upstream:       u,
		Client:         upstreamClient,
		AuditPath:      strings.TrimSpace(*auditPath),
		MaxBodyBytes:   *maxBody,
		BurstWindow:    *burstWindow,
		BurstThreshold: *burstThreshold,
		Actor:          "sift-shield",
	}

	var siemSink *siem.Sink
	if strings.TrimSpace(*siemWebhook) != "" {
		s, err := siem.NewSink(siem.SinkConfig{URL: strings.TrimSpace(*siemWebhook)})
		if err != nil {
			fmt.Fprintln(os.Stderr, "shield: siem:", err)
			exitProcess(1)
		}
		siemSink = s
		cfg.SIEM = s
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.Close(ctx)
		}()
	}

	gw, err := shield.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shield:", err)
		exitProcess(1)
	}
	defer func() { _ = gw.Close() }()

	statusFile := strings.TrimSpace(*statusPath)
	writeStatus := func(running bool) {
		if statusFile == "" {
			return
		}
		st := shield.Status{
			Running:   running,
			Listen:    *listen,
			Upstream:  u.String(),
			UpdatedAt: time.Now().UTC(),
			Counters:  gw.Counters(),
		}
		if err := shield.WriteStatus(statusFile, st); err != nil {
			fmt.Fprintln(os.Stderr, "shield: status write:", err)
		}
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Status ticker
	stopStatus := make(chan struct{})
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				writeStatus(true)
			case <-stopStatus:
				return
			}
		}
	}()
	writeStatus(true)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	fmt.Fprintf(os.Stderr, "sift shield: listening on %s -> upstream %s (policy: %d active)\n", *listen, u.String(), gw.Counters().ActivePolicies)

	select {
	case <-ctx.Done():
		// graceful shutdown
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			close(stopStatus)
			writeStatus(false)
			fmt.Fprintln(os.Stderr, "shield:", err)
			exitProcess(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	close(stopStatus)
	writeStatus(false)

	// If we got a serve error not due to shutdown, report? already handled.
	_ = siemSink
}

func shieldUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  sift shield --listen 127.0.0.1:8443 --upstream http://127.0.0.1:8080 \
    [--audit PATH] [--siem-webhook URL] [--status PATH] \
    [--burst-threshold N] [--burst-window 250ms] [--max-body BYTES]

Options:
  --listen            Listen address (default 127.0.0.1:8443)
  --upstream          Upstream base URL (required)
  --audit             Hash-chained audit log path (default: ~/.Sift/audit.jsonl; empty disables)
  --siem-webhook      SIEM webhook URL (optional)
  --status            Status JSON path (default: ~/.Sift/shield-status.json)
  --burst-threshold   Max spend-path requests per window before blocking (default 4)
  --burst-window      Burst window (default 250ms)
  --max-body          Max request body bytes to inspect (default 1048576)

Shield inspects inbound requests and blocks common exploit/race patterns before proxying to upstream.`)
}
