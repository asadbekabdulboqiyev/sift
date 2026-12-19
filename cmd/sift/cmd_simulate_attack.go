package main

// cmd_simulate_attack.go implements `sift simulate-attack`: a bounded,
// non-destructive adversary-emulation chain (internal/adversary) with a
// cryptographically sealed report.
//
// The authorization gate runs exactly like `sift pentest` (an authorization
// ticket is required), state-changing probes need --allow-state-probes and,
// on a production-tagged target, an approved quorum request, and the circuit
// breaker aborts the chain when the target starts failing.

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/adversary"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/siem"
)

// printSimulateAttackHelp is the command's own usage text.
func printSimulateAttackHelp() {
	fmt.Print(`sift simulate-attack -- bounded, non-destructive adversary emulation

  sift simulate-attack --target https://bank.example --authorized TICKET-1
  sift simulate-attack --target https://bank.example --authorized TICKET-1 \
       --persona banking-insider --auth-a "Bearer alice" --auth-b "Bearer bob"

  --persona external-apt|banking-insider   kill-chain profile (default external-apt)
  --auth-a / --auth-b <value>              credentials replayed for the BOLA pivot
  --allow-state-probes                    permit POST/PUT canaries (never on
                                          production without a quorum approval)
  --auto-abort-5xx-pct <pct>               circuit breaker threshold (default 25)
  --out report.json --html report.html     sealed JSON + HTML output
  --siem-webhook <url>                    dispatch high/critical findings to SIEM

Every request stays on the exact target host; redirects are never followed and
the chain stops at the first proven pivot.
`)
}

func cmdSimulateAttack() {
	if len(os.Args) > 2 {
		switch os.Args[2] {
		case "help", "-h", "--help":
			printSimulateAttackHelp()
			return
		}
	}
	fs := flag.NewFlagSet("simulate-attack", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		target      string
		persona     string
		authorized  string
		authA       string
		authB       string
		allowHosts  string
		allowState  bool
		autoAbort   float64
		out         string
		htmlOut     string
		siemWebhook string
		environment string
		signerRef   string
	)
	fs.StringVar(&target, "target", "", "target URL (required)")
	fs.StringVar(&persona, "persona", string(adversary.PersonaExternalAPT), "attacker persona: external-apt | banking-insider")
	fs.StringVar(&authorized, "authorized", "", "authorization ticket id granted by an approver (required)")
	fs.StringVar(&authA, "auth-a", "", "Authorization header value for user A")
	fs.StringVar(&authB, "auth-b", "", "Authorization header value for user B")
	fs.StringVar(&allowHosts, "allow-host", "", "comma-separated host allowlist the target must belong to")
	fs.BoolVar(&allowState, "allow-state-probes", false, "permit POST/PUT canaries (never on a production target without quorum)")
	fs.Float64Var(&autoAbort, "auto-abort-5xx-pct", 25, "trip the circuit breaker when the target's 5xx rate exceeds this percentage over 5s (0 disables)")
	fs.StringVar(&out, "out", "", "write the sealed JSON report here (default: stdout)")
	fs.StringVar(&htmlOut, "html", "", "also write an HTML report here")
	fs.StringVar(&siemWebhook, "siem-webhook", "", "SIEM webhook for high/critical findings (default: $SIFT_SIEM_WEBHOOK)")
	fs.StringVar(&environment, "environment", "", "deployment tag; production requires quorum for state probes (default: $SIFT_ENVIRONMENT)")
	fs.StringVar(&signerRef, "signer", "", "signing key for the report (default: the persistent certificate key)")
	parseFlags(fs, os.Args[2:])

	if strings.TrimSpace(target) == "" || strings.TrimSpace(authorized) == "" {
		fatal(fmt.Errorf("simulate-attack: --target and --authorized are required (authorized testing only)"))
	}
	if environment == "" {
		environment = os.Getenv("SIFT_ENVIRONMENT")
	}
	production := strings.EqualFold(strings.TrimSpace(environment), "production")

	// Same admission gate as pentest: it also installs the air-gap dial rule
	// when SIFT_AIR_GAPPED is set and refuses external targets in that mode.
	_ = enforceAuthz(authz.OpPentest, []string{target}, os.Args, gateOptions{authorized: authorized})

	if allowState && production {
		requireQuorumStrict(quorum.ActionProductionPentest, quorumResource(target))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	circuit := guard.NewCircuit(guard.CircuitConfig{
		Threshold:  autoAbort / 100,
		Window:     5 * time.Second,
		MinSamples: 20,
	})
	circuit.OnTrip(stop)
	guard.SetCircuit(circuit)
	authz.SetDialGuard(guard.DialGuard)
	defer func() {
		guard.SetCircuit(nil)
		guard.ResetEmergencyStop()
		authz.SetDialGuard(nil)
	}()

	cfg := adversary.Config{
		Target:           target,
		Persona:          adversary.Persona(persona),
		AuthA:            authHeader(authA),
		AuthB:            authHeader(authB),
		AllowStateProbes: allowState,
		Production:       production,
		Circuit:          circuit,
	}
	for _, h := range strings.Split(allowHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			cfg.AllowedHosts = append(cfg.AllowedHosts, h)
		}
	}
	rep, err := adversary.Run(ctx, cfg)
	if err != nil {
		fatal(err)
	}

	// Seal with the configured signer (default: the persistent certificate
	// key, so the report verifies with the same trust root as certificates).
	var signer attest.Signer
	if signerRef != "" {
		signer, err = attest.ResolveSigner(ctx, signerRef)
	} else {
		kp, _, kerr := attest.LoadOrCreateKeypairPEM(defaultCertificateKeyPath())
		if kerr != nil {
			fatal(kerr)
		}
		signer = attest.KeypairSigner{KP: kp}
	}
	if err != nil {
		fatal(err)
	}
	if err := rep.Seal(ctx, signer); err != nil {
		fatal(fmt.Errorf("seal report: %w", err))
	}

	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fatal(err)
	}
	if out != "" {
		if err := atomicWriteFile(out, append(raw, '\n'), 0o600); err != nil {
			fatal(err)
		}
		fmt.Fprintf(os.Stderr, "report written to %s (sealed, %d finding(s))\n", out, len(rep.Findings))
	} else {
		fmt.Println(string(raw))
	}
	if htmlOut != "" {
		if err := atomicWriteFile(htmlOut, []byte(renderAdversaryHTML(rep)), 0o600); err != nil {
			fatal(err)
		}
		fmt.Fprintf(os.Stderr, "HTML report written to %s\n", htmlOut)
	}

	if siemWebhook == "" {
		siemWebhook = os.Getenv("SIFT_SIEM_WEBHOOK")
	}
	if siemWebhook != "" {
		dispatchAdversaryToSIEM(ctx, siemWebhook, rep)
	}
}

// authHeader turns a bare token into a bearer header value.
func authHeader(tok string) map[string]string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return nil
	}
	if !strings.Contains(tok, " ") {
		tok = "Bearer " + tok
	}
	return map[string]string{"Authorization": tok}
}

// dispatchAdversaryToSIEM sends high/critical findings through the durable SIEM
// notifier (bounded queue, retries, disk spool when configured).
func dispatchAdversaryToSIEM(ctx context.Context, webhook string, rep *adversary.Report) {
	n := siem.New(siem.Config{URL: webhook})
	n.Start()
	defer func() { _ = n.Close() }()
	sent := 0
	for _, f := range rep.Findings {
		if f.Severity != "high" && f.Severity != "critical" {
			continue
		}
		ev := siem.Event{
			Timestamp: time.Now().UTC(),
			Source:    "sift.simulate-attack",
			Severity:  f.Severity,
			Message:   f.ID + " " + f.Title,
			Fields: map[string]string{
				"target":    rep.Target,
				"persona":   string(rep.Persona),
				"technique": f.MITRE.TechniqueID,
				"tactic":    f.MITRE.Tactic,
			},
		}
		if err := n.Send(ctx, ev); err != nil {
			fmt.Fprintf(os.Stderr, "warning: SIEM dispatch: %v\n", err)
			continue
		}
		sent++
	}
	fmt.Fprintf(os.Stderr, "SIEM: %d event(s) queued\n", sent)
}

// renderAdversaryHTML is a self-contained, print-ready report.
func renderAdversaryHTML(rep *adversary.Report) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Adversary Emulation Report</title><style>
body{font:14px/1.6 -apple-system,"Segoe UI",Roboto,sans-serif;background:#F8FAFC;color:#0F172A;margin:0}
.doc{max-width:900px;margin:24px auto;background:#fff;border:1px solid #E2E8F0;box-shadow:0 8px 30px rgba(15,23,42,.08)}
.hero{background:#0F172A;color:#fff;padding:24px 30px}.hero h1{margin:0;font-size:22px;letter-spacing:.08em}
section{padding:18px 30px;border-top:1px solid #E2E8F0}h2{font-size:12px;text-transform:uppercase;letter-spacing:.12em;color:#475569}
table{width:100%;border-collapse:collapse}td,th{padding:7px 8px;border-bottom:1px solid #E2E8F0;text-align:left;font-size:13px;vertical-align:top}
code{font-family:"IBM Plex Mono",Menlo,monospace;font-size:12px}.sev-high{color:#B45309;font-weight:700}.sev-medium{color:#92400E}
.muted{color:#64748B}</style></head><body><div class="doc">`)
	fmt.Fprintf(&b, `<div class="hero"><h1>ADVERSARY EMULATION REPORT</h1><div>%s · persona %s · stopped: %s</div></div>`,
		html.EscapeString(rep.Target), html.EscapeString(string(rep.Persona)), html.EscapeString(rep.Stopped))

	b.WriteString(`<section><h2>Findings</h2>`)
	if len(rep.Findings) == 0 {
		b.WriteString(`<p class="muted">No confirmed weakness in this chain.</p>`)
	} else {
		b.WriteString(`<table><tr><th>ID</th><th>Severity</th><th>Title</th><th>MITRE</th><th>Detail</th></tr>`)
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td class="sev-%s">%s</td><td>%s</td><td><code>%s</code><br><span class="muted">%s</span></td><td>%s</td></tr>`,
				html.EscapeString(f.ID), html.EscapeString(f.Severity), html.EscapeString(f.Severity),
				html.EscapeString(f.Title), html.EscapeString(f.MITRE.TechniqueID), html.EscapeString(f.MITRE.Tactic),
				html.EscapeString(f.Detail))
		}
		b.WriteString(`</table>`)
	}
	b.WriteString(`</section><section><h2>Kill chain</h2><table><tr><th>#</th><th>Step</th><th>MITRE</th><th>Status</th><th>Blocked / proof</th></tr>`)
	for _, st := range rep.Steps {
		detail := st.Blocked
		if detail == "" && st.Proof != nil {
			detail = st.Proof.Response
		}
		fmt.Fprintf(&b, `<tr><td>%d</td><td>%s</td><td><code>%s</code></td><td>%d</td><td>%s</td></tr>`,
			st.N, html.EscapeString(st.Name), html.EscapeString(st.MITRE.TechniqueID), st.Status, html.EscapeString(detail))
	}
	b.WriteString(`</table></section><section><h2>Seal</h2>`)
	fmt.Fprintf(&b, `<p>Ed25519 signer: <code>%s</code></p><p>Signature: <code>%s</code></p>`,
		html.EscapeString(rep.PublicKey), html.EscapeString(rep.Signature))
	b.WriteString(`</section></div></body></html>`)
	return b.String()
}
