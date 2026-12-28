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

	"github.com/asadbekabdulboqiyev/sift/internal/alerting"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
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
	mode := fs.String("mode", "inline", "shield mode: inline or mirror")
	gluttony := fs.Bool("gluttony", false, "inline deception: absorb attackers into decoy honeypot responses")
	forensicKeyPath := fs.String("forensic-key", filepath.Join(authz.ConfigHome(), "shield-forensic-key.pem"), "Ed25519 key for signing forensic receipts (created if missing)")
	workers := fs.Int("workers", 4, "mirror inspection workers")
	mirrorQueue := fs.Int("mirror-queue", 1024, "bounded mirror inspection queue")
	banWebhook := fs.String("ban-webhook", "", "mirror mode: POST a signed BLOCK_CLIENT payload here when a client is banned")
	upstreamCA := fs.String("upstream-ca", "", "PEM CA bundle to verify the upstream TLS certificate (private bank CA)")
	upstreamInsecure := fs.Bool("upstream-insecure-skip-verify", false, "skip upstream TLS verification (self-signed lab upstreams only)")
	kernelMode := fs.Bool("kernel", false, "also drop banned clients in the kernel XDP datapath (needs -tags ebpf on Linux, CAP_NET_ADMIN and --kernel-iface)")
	kernelIface := fs.String("kernel-iface", "", "network interface for the XDP program (e.g. eth0)")
	kernelRate := fs.Uint64("kernel-rate", 1000, "XDP per-source packet rate limit (packets/s)")
	kernelBurst := fs.Uint64("kernel-burst", 2000, "XDP per-source burst (packets)")

	if err := fs.Parse(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			shieldUsage(os.Stdout)
			return
		}
		shieldErr(err)
		shieldUsage(os.Stderr)
		exitProcess(2)
	}

	// SOC alerting transports (SMTP/webhook) for ban and shield events: a
	// no-op unless SIFT_SMTP_* / SIFT_ALERT_WEBHOOK_URL are configured.
	if disp := alerting.FromEnv(); disp != nil {
		alerting.Configure(disp)
		disp.Start(context.Background())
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
		MaxIdleConnsPerHost:   shield.DefaultMaxIdleConnsPerHost,
		MaxConnsPerHost:       shield.DefaultMaxConnsPerHost,
		ResponseHeaderTimeout: shield.DefaultResponseHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if err := shield.ConfigureUpstreamTLS(baseTransport, *upstreamCA, *upstreamInsecure); err != nil {
		shieldErr(err)
		exitProcess(1)
	}
	guardedTransport, guardCloser, err := guardproxy.WrapTransport(baseTransport, nil)
	if err != nil {
		shieldErr(err)
		exitProcess(1)
	}
	defer func() { _ = guardCloser.Close() }()
	upstreamClient := &http.Client{Transport: guardedTransport}

	// Load or create forensic signing key (best-effort but explicit).
	var forensicKey *attest.Keypair
	if kpPath := strings.TrimSpace(*forensicKeyPath); kpPath != "" {
		if kp, err := attest.LoadKeypairPEM(kpPath); err == nil {
			forensicKey = kp
		} else if errors.Is(err, os.ErrNotExist) {
			kp, genErr := attest.GenerateKeypair()
			if genErr != nil {
				fmt.Fprintln(os.Stderr, "shield: generate forensic key:", genErr)
				exitProcess(1)
			}
			if saveErr := attest.SaveKeypairPEM(kp, kpPath); saveErr != nil {
				fmt.Fprintln(os.Stderr, "shield: save forensic key:", saveErr)
				exitProcess(1)
			}
			forensicKey = kp
		} else {
			// If missing due to path not existing, LoadKeypairPEM returns a parse/open error; check file existence.
			if _, statErr := os.Stat(kpPath); errors.Is(statErr, os.ErrNotExist) {
				kp, genErr := attest.GenerateKeypair()
				if genErr != nil {
					fmt.Fprintln(os.Stderr, "shield: generate forensic key:", genErr)
					exitProcess(1)
				}
				if saveErr := attest.SaveKeypairPEM(kp, kpPath); saveErr != nil {
					fmt.Fprintln(os.Stderr, "shield: save forensic key:", saveErr)
					exitProcess(1)
				}
				forensicKey = kp
			} else {
				fmt.Fprintln(os.Stderr, "shield: load forensic key:", err)
				exitProcess(1)
			}
		}
	}

	// Kernel datapath: optional, never fatal. Without the tagged XDP loader the
	// attacher states the fallback and the user-space ban keeps working.
	var kernelAtt shield.KernelAttacher
	if *kernelMode {
		kernelAtt = shield.NewKernelAttacher(shield.KernelOptions{
			Interface: strings.TrimSpace(*kernelIface),
			Config: shield.KernelConfig{
				RatePerSec: *kernelRate, Burst: *kernelBurst,
				TTL: 15 * time.Minute, Enabled: true,
			},
		})
		fmt.Fprintln(os.Stderr, kernelAtt.Status())
		defer func() { _ = kernelAtt.Close() }()
	}

	cfg := shield.Config{
		Upstream:       u,
		Client:         upstreamClient,
		AuditPath:      strings.TrimSpace(*auditPath),
		MaxBodyBytes:   *maxBody,
		BurstWindow:    *burstWindow,
		BurstThreshold: *burstThreshold,
		Actor:          "sift-shield",
		Mode:           strings.TrimSpace(*mode),
		Gluttony:       *gluttony,
		ForensicKey:    forensicKey,
		BanWebhook:     strings.TrimSpace(*banWebhook),
		BanWebhookKey:  forensicKey,
		KernelSink: func(b shield.KernelBlock) {
			if kernelAtt != nil {
				_ = kernelAtt.Sync([]shield.KernelBlock{b})
			}
		},
		Workers:           *workers,
		MirrorQueue:       *mirrorQueue,
		MaxForensicEvents: 4096,
		BanCapacity:       1024,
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
		shieldErr(err)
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
			Mode:      gw.Mode(),
			Counters:  gw.Counters(),
		}
		if err := shield.WriteStatus(statusFile, st); err != nil {
			fmt.Fprintln(os.Stderr, "shield: status write:", err)
		}
	}

	srv := shield.NewHTTPServer(*listen, gw, shield.ServerOptions{})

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

	if gw.Mode() == "mirror" {
		fmt.Fprintf(os.Stderr, "sift shield: listening on %s (mode=mirror, upstream not dialed; shadow tap) (policy: %d active)\n", *listen, gw.Counters().ActivePolicies)
	} else {
		fmt.Fprintf(os.Stderr, "sift shield: listening on %s -> upstream %s (mode=inline, gluttony=%v) (policy: %d active)\n", *listen, u.String(), *gluttony, gw.Counters().ActivePolicies)
	}

	select {
	case <-ctx.Done():
		// graceful shutdown
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			close(stopStatus)
			writeStatus(false)
			shieldErr(err)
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
    [--mode inline|mirror] [--gluttony] [--audit PATH] [--siem-webhook URL] [--status PATH] \
    [--burst-threshold N] [--burst-window 250ms] [--max-body BYTES]

Options:
  --listen            Listen address (default 127.0.0.1:8443)
  --upstream          Upstream base URL (required; in mirror mode never dialed)
  --mode              inline (default) or mirror (shadow tap, 202 + async inspect)
  --gluttony          Inline deception: absorb attacks into decoy honeypot responses
  --forensic-key      Ed25519 PEM key for signing forensic receipts (default: ~/.Sift/shield-forensic-key.pem)
  --workers           Mirror inspection workers (default 4)
  --mirror-queue      Bounded mirror inspection queue (default 1024)
  --ban-webhook       Mirror mode: signed BLOCK_CLIENT enforcement payload URL
  --upstream-ca       PEM CA bundle for the upstream TLS certificate
  --upstream-insecure-skip-verify  Skip upstream TLS verification (lab only)
  --audit             Hash-chained audit log path (default: ~/.Sift/audit.jsonl; empty disables)
  --siem-webhook      SIEM webhook URL (optional)
  --status            Status JSON path (default: ~/.Sift/shield-status.json)
  --burst-threshold   Max spend-path requests per window before blocking (default 4)
  --burst-window      Burst window (default 250ms)
  --max-body          Max request body bytes to inspect (default 1048576)

Shield inspects inbound requests and blocks common exploit/race patterns before proxying to upstream.`)
}

// shieldErr prints an error once: library errors already start with
// "shield: ", so the CLI prefix is added only when it is missing (the old
// print produced "shield: shield: open audit log: ...").
func shieldErr(err error) {
	msg := err.Error()
	if !strings.HasPrefix(msg, "shield: ") {
		msg = "shield: " + msg
	}
	fmt.Fprintln(os.Stderr, msg)
}
