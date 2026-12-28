package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/adversary"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/compliance"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	proreport "github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/sarifexport"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bizlogic"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bola"
)

type auditAutopilotOptions struct {
	target            string
	authorized        string
	ticket            string
	outDir            string
	timeout           time.Duration
	jsonOut           bool
	argv              []string
	auditPath         string
	policyPath        string
	complianceProfile string
	tls               bool
	pqc               bool
	zkRedact          string
	format            string
	sarifOut          string
}

type auditAutopilotSummary struct {
	Target       string                      `json:"target"`
	Grade        string                      `json:"grade"`
	RiskScore    int                         `json:"risk_score"`
	Verdict      string                      `json:"verdict"`
	Certificate  string                      `json:"certificate_json"`
	PDF          string                      `json:"pdf"`
	VC           string                      `json:"vc_json"`
	SealedProof  string                      `json:"sealed_proof,omitempty"`
	FindingCount int                         `json:"finding_count"`
	Covered      []string                    `json:"covered"`
	Compliance   []certificate.ControlStatus `json:"compliance,omitempty"`
}

func cmdAuditAutopilot(args []string) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o auditAutopilotOptions
	fs.StringVar(&o.authorized, "authorized", "", "authorization ticket id")
	fs.StringVar(&o.ticket, "ticket", "", "deprecated (ignored): self-serve domain proof is used for public active targets")
	fs.StringVar(&o.outDir, "out-dir", "./audit-out", "output directory")
	fs.DurationVar(&o.timeout, "timeout", 90*time.Second, "overall timeout")
	fs.BoolVar(&o.jsonOut, "json", false, "machine-readable summary")
	fs.StringVar(&o.format, "format", "", "Output format: json, sarif")
	fs.StringVar(&o.sarifOut, "sarif-out", "", "Write SARIF 2.1.0 report to this file")
	fs.StringVar(&o.policyPath, "policy", "", "authorization policy JSON")
	fs.StringVar(&o.auditPath, "audit-log", "", "audit log path")
	fs.StringVar(&o.complianceProfile, "compliance-profile", "", "regulatory matrix profile(s), comma-separated: cbu-uz, pci-dss, dora, swift-csp, owasp-api-top10, iso27001")
	fs.BoolVar(&o.tls, "tls", false, "run the TLS configuration stage (https targets): protocol, cipher and certificate checks")
	sealedV7SummaryFlags(fs, &o.pqc, &o.zkRedact)
	// Accept but ignore common authz flags for parity.
	var allowPrivate bool
	var webhook string
	fs.BoolVar(&allowPrivate, "allow-private", false, "")
	fs.StringVar(&webhook, "notify-webhook", "", "")

	// Reorder so flags work after positional target.
	var positional []string
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			// flags with values
			if !strings.Contains(a, "=") {
				switch a {
				case "--authorized", "--ticket", "--out-dir", "--timeout", "--policy", "--audit-log", "--notify-webhook", "--compliance-profile", "--zk-redact", "--format", "--sarif-out":
					if i+1 < len(args) {
						i++
						flags = append(flags, args[i])
					}
				}
			}
		} else {
			positional = append(positional, a)
		}
	}
	if err := fs.Parse(flags); err != nil {
		if err == flag.ErrHelp {
			auditAutopilotUsage()
			return
		}
		fatal(fmt.Errorf("audit: %w", err))
	}
	if len(positional) == 0 {
		auditAutopilotUsage()
		exitProcess(2)
	}
	o.target = strings.TrimSpace(positional[0])
	o.argv = os.Args
	summary, err := runAuditAutopilot(o, gateOptions{
		policyPath:   o.policyPath,
		auditPath:    o.auditPath,
		webhook:      webhook,
		allowPrivate: allowPrivate,
		authorized:   o.authorized,
		ticket:       o.ticket,
	})
	if err != nil {
		fatal(err)
	}
	if strings.EqualFold(o.format, "sarif") || o.sarifOut != "" {
		if o.sarifOut == "" {
			o.sarifOut = filepath.Join(o.outDir, "sift-audit.sarif")
		}
		if err := writeAuditSARIF(summary.Certificate, o.sarifOut, o.target); err != nil {
			fatal(err)
		}
		fmt.Printf("  sarif    %s\n", o.sarifOut)
	}
	if o.jsonOut || strings.EqualFold(o.format, "json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return
	}
	fmt.Printf("Audit complete\n")
	fmt.Printf("  target   %s\n", summary.Target)
	fmt.Printf("  result   grade %s · risk %d/100 · %s\n", summary.Grade, summary.RiskScore, summary.Verdict)
	fmt.Printf("  findings %d\n", summary.FindingCount)
	if len(summary.Compliance) > 0 {
		fmt.Printf("  compliance %s\n", summary.Compliance[0].Framework)
		for _, row := range summary.Compliance {
			fmt.Printf("    %-10s %-18s %s\n", row.Status, row.ID, row.Title)
		}
	}
	fmt.Println("  files")
	fmt.Printf("    %s\n", summary.Certificate)
	fmt.Printf("    %s\n", summary.PDF)
	fmt.Printf("    %s\n", summary.VC)
	if summary.SealedProof != "" {
		fmt.Printf("    %s\n", summary.SealedProof)
	}
	fmt.Printf("Verify: Sift certificate %s\n", summary.Certificate)
}

func auditAutopilotUsage() {
	fmt.Fprint(os.Stderr, `usage: Sift audit <target-url> [--authorized <ticket>] [--out-dir ./audit-out] [--timeout 90s] [--json]

Runs a safe, read-only audit autopilot and emits a ss-cert/v6 certificate bundle.

  --authorized <ticket>  authorization ticket id (required for non-loopback targets)
  --out-dir <dir>        output directory (default ./audit-out)
  --timeout <duration>   overall timeout (default 90s)
  --compliance-profile <id>[,<id>...]  attach one or more regulatory matrices
                         to the certificate: cbu-uz, pci-dss, dora, swift-csp,
                         owasp-api-top10, iso27001
  --tls                  also probe the TLS configuration (https targets):
                         protocol version, cipher suite, certificate chain
  --pqc                  also seal an ss-cert/v7-pqc proof (hybrid
                         Ed25519 + ML-DSA-65 + SLH-DSA) of the certificate
  --zk-redact <spec>     attach a redacted ZK-audit proof over numeric claims:
                         name=op:bound[,name=op:bound...] (op: lt, le, eq)
  --json                 machine-readable summary
`)
}

func runAuditAutopilot(o auditAutopilotOptions, g gateOptions) (auditAutopilotSummary, error) {
	if err := validateAuditTarget(o.target); err != nil {
		return auditAutopilotSummary{}, err
	}
	if o.timeout <= 0 {
		o.timeout = 90 * time.Second
	}
	if strings.TrimSpace(o.outDir) == "" {
		o.outDir = "./audit-out"
	}
	complianceProfiles := compliance.ParseList(o.complianceProfile)
	for _, id := range complianceProfiles {
		if _, ok := compliance.Lookup(id); !ok {
			return auditAutopilotSummary{}, fmt.Errorf("unknown compliance profile %q (supported: %s)", id, strings.Join(compliance.Supported(), ", "))
		}
	}
	if o.argv == nil {
		o.argv = []string{"sift", "audit", o.target}
	}

	// Authorization (same gate as pentest). This appends the decision to the audit trail.
	outcome := authzDecision(authz.OpPentest, []string{o.target}, o.argv, g)
	if !outcome.Allowed {
		return auditAutopilotSummary{}, fmt.Errorf("authorization denied: %s", outcome.Reason)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
			Control: authz.DialControl(outcome.ClassValue),
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if err := applyPentestTLS(transport); err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("transport: %w", err)
	}
	rt, err := wrapPentestRT(transport)
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("transport: %w", err)
	}
	client := &http.Client{Transport: rt, Timeout: 30 * time.Second}

	started := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()

	var (
		findings []certificate.Finding
		covered  []string
		cap      *certificate.Capacity
	)

	// a. BAS verification (read-only)
	fmt.Fprintln(os.Stderr, "    [1/5] BAS verification (read-only)")
	basFindings, err := runAuditBAS(ctx, o.target, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "          BAS stage skipped: %v\n", err)
	} else {
		findings = append(findings, basFindings...)
		covered = append(covered, "bas")
	}

	// b. Authorization & business-logic probes
	fmt.Fprintln(os.Stderr, "    [2/5] Authorization and business-logic probes")
	bolaFindings, err := runAuditBOLA(ctx, o.target, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "          BOLA probes skipped: %v\n", err)
	} else {
		findings = append(findings, bolaFindings...)
		covered = append(covered, "bola")
	}
	bizFindings, bizRan, err := runAuditBizLogic(ctx, o.target, client)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "          business-logic probes skipped: %v\n", err)
	case bizRan:
		findings = append(findings, bizFindings...)
		covered = append(covered, "bizlogic")
	default:
		fmt.Fprintln(os.Stderr, "          business-logic probes skipped: no safe mutation template")
	}
	_ = bizlogic.Config{} // keep import meaningful in case of refactors

	// c. Banking suite: GraphQL attack engine + response DLP.
	fmt.Fprintln(os.Stderr, "    [3/5] Banking suite (GraphQL engine + response DLP)")
	if suiteFindings, suiteRan := runAuditBankingSuite(ctx, o.target, client); suiteRan {
		findings = append(findings, suiteFindings...)
		covered = append(covered, "graphql", "dlp")
	}

	// d. Bounded load check
	fmt.Fprintln(os.Stderr, "    [4/5] Bounded load check")
	var loadPerf auditLoadPerf
	loadFinding, loadCap, perf, err := runAuditLoad(ctx, o.target, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "          load check skipped: %v\n", err)
	} else {
		loadPerf = perf
		if loadFinding != nil {
			findings = append(findings, *loadFinding)
		}
		if loadCap != nil {
			cap = loadCap
			covered = append(covered, "load")
		}
	}

	// e. TLS configuration (opt-in). Off by default so an existing audit
	// invocation keeps producing the same signed output; the stage probes the
	// transport only when the operator asks for it.
	if o.tls {
		if !auditTLSEnabled(o.target) {
			fmt.Fprintln(os.Stderr, "    [tls] TLS configuration skipped: the target is not https")
		} else {
			fmt.Fprintln(os.Stderr, "    [tls] TLS configuration (protocol, cipher, certificate)")
			if tlsFindings, tlsRan := runAuditTLS(ctx, o.target, authz.DialControl(outcome.ClassValue)); tlsRan {
				findings = append(findings, tlsFindings...)
				covered = append(covered, "tls")
			}
		}
	}

	var matrix []certificate.ControlStatus
	if len(complianceProfiles) > 0 {
		m, err := compliance.MapMany(complianceProfiles, findings, covered)
		if err != nil {
			return auditAutopilotSummary{}, err
		}
		matrix = m
	}

	ended := time.Now().UTC()
	findings = normalizeFindings(findings)
	counts := countFindings(findings)
	risk, grade := auditRiskAndGrade(counts)
	verdict := proreport.VerdictFor(counts.Critical, counts.High, counts.Medium, counts.Low)
	duration := ended.Sub(started)
	if duration <= 0 {
		duration = time.Millisecond
		ended = started.Add(duration)
	}

	a := certificate.Assessment{
		Tool:         "Sift",
		ToolVersion:  buildVersion,
		Target:       o.target,
		Scope:        outcome.Class + " (authorized " + strings.TrimSpace(o.authorized) + ")",
		Started:      started.Format(time.RFC3339Nano),
		Ended:        ended.Format(time.RFC3339Nano),
		Duration:     duration.String(),
		RiskScore:    risk,
		Grade:        grade,
		Verdict:      verdict,
		Counts:       counts,
		Profile:      "audit-autopilot",
		Findings:     findings,
		Covered:      uniqueStringsSorted(covered),
		Capacity:     cap,
		P95MS:        loadPerf.P95MS,
		P99MS:        loadPerf.P99MS,
		ErrorRatePct: loadPerf.ErrorRatePct,
		AvgRPS:       loadPerf.AvgRPS,
		Issuer:       "Sift assessment",
		SignedAt:     ended.Format(time.RFC3339Nano),
	}
	for _, row := range matrix {
		a.Compliance = append(a.Compliance, certificate.ComplianceResult{
			Framework: row.Framework, ID: row.ID, Title: row.Title, Status: row.Status,
		})
	}

	fmt.Fprintln(os.Stderr, "    [5/5] Issuing certificate bundle")
	if err := os.MkdirAll(o.outDir, 0o750); err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("create out dir: %w", err)
	}

	kp, err := loadOrCreateAuditKey()
	if err != nil {
		return auditAutopilotSummary{}, err
	}
	// prevHash: best-effort from latest cert in SIFT_HOME; empty acceptable.
	prevHash := latestCertHash()
	cert, err := certificate.IssueV6(kp, a, prevHash, "", certificate.DefaultInstitutional(a, "Sift assessment"))
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("issue certificate: %w", err)
	}

	jdata, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("marshal certificate: %w", err)
	}
	pdf, err := certificate.RenderPDF(cert)
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("render pdf: %w", err)
	}
	vc, err := certificate.ExportW3CVC(cert, kp)
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("export vc: %w", err)
	}
	vcData, err := json.MarshalIndent(vc, "", "  ")
	if err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("marshal vc: %w", err)
	}

	base := sanitizeHostname(mustParseHost(o.target)) + "-" + cert.CertificateID
	jsonPath := filepath.Join(o.outDir, base+".json")
	pdfPath := filepath.Join(o.outDir, base+".pdf")
	vcPath := filepath.Join(o.outDir, base+".vc.json")
	if err := os.WriteFile(jsonPath, jdata, 0o600); err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("write json: %w", err)
	}
	if err := os.WriteFile(pdfPath, pdf, 0o600); err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("write pdf: %w", err)
	}
	if err := os.WriteFile(vcPath, vcData, 0o600); err != nil {
		return auditAutopilotSummary{}, fmt.Errorf("write vc: %w", err)
	}

	// Opt-in v7 extension: a sealed PQC and/or redacted ZK proof over the
	// certificate's own claims. The v6 bundle above stays the primary artifact.
	sealedPath := ""
	if o.pqc || strings.TrimSpace(o.zkRedact) != "" {
		claims, err := claimsFromReport(jdata)
		if err != nil {
			return auditAutopilotSummary{}, fmt.Errorf("sealed proof claims: %w", err)
		}
		bundle, err := attest.BuildRedacted(claims, []string{"grade"}, kp, attest.RedactedOptions{Issuer: "Sift assessment"})
		if err != nil {
			return auditAutopilotSummary{}, fmt.Errorf("sealed proof bundle: %w", err)
		}
		env, err := buildSealedV7(bundle, claims, o.pqc, o.zkRedact)
		if err != nil {
			return auditAutopilotSummary{}, fmt.Errorf("sealed proof: %w", err)
		}
		sealedPath = filepath.Join(o.outDir, base+".sealed.json")
		if err := writeSealedV7(sealedPath, env); err != nil {
			return auditAutopilotSummary{}, fmt.Errorf("write sealed proof: %w", err)
		}
	}

	return auditAutopilotSummary{
		Target:       o.target,
		Grade:        grade,
		RiskScore:    risk,
		Verdict:      verdict,
		Certificate:  jsonPath,
		PDF:          pdfPath,
		VC:           vcPath,
		SealedProof:  sealedPath,
		FindingCount: len(findings),
		Covered:      uniqueStringsSorted(covered),
		Compliance:   matrix,
	}, nil
}

func validateAuditTarget(raw string) error {
	u, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid target URL %q (expected absolute http/https URL)", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("unsupported target scheme %q (use http or https)", u.Scheme)
	}
}

func runAuditBAS(ctx context.Context, target string, client *http.Client) ([]certificate.Finding, error) {
	rep, err := adversary.Run(ctx, adversary.Config{
		Target:           target,
		Persona:          adversary.PersonaExternalAPT,
		AllowStateProbes: false,
		Production:       true,
		Client:           client,
		Circuit:          guard.CurrentCircuit(),
		MaxSteps:         24,
	})
	if err != nil {
		return nil, err
	}
	out := make([]certificate.Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		out = append(out, certificate.Finding{
			ID:          f.ID,
			Severity:    normalizeSeverity(f.Severity),
			Title:       f.Title,
			Evidence:    f.Detail,
			Category:    "bas",
			CWE:         "",
			Confidence:  confidenceFromFloat(f.Confidence),
			Remediation: f.Remediation,
		})
	}
	return out, nil
}

func runAuditBOLA(ctx context.Context, target string, client *http.Client) ([]certificate.Finding, error) {
	// Safe read-only differential: same request replayed as A/B/unauth with synthetic headers.
	// No credentials required; this catches obvious unauthenticated exposure / missing auth.
	report, err := bola.Run(ctx, bola.Config{
		BaseURL: target,
		UserA:   map[string]string{"Authorization": "Bearer sift-audit-user-a"},
		UserB:   map[string]string{"Authorization": "Bearer sift-audit-user-b"},
		Client:  client,
		Timeout: 10 * time.Second,
	}, []bola.Request{{Method: http.MethodGet, Path: "/"}})
	if err != nil {
		return nil, err
	}
	out := make([]certificate.Finding, 0, len(report.Findings))
	for _, f := range report.Findings {
		out = append(out, certificate.Finding{
			ID:          "BOLA-" + strings.ToUpper(f.Kind),
			Severity:    normalizeSeverity(f.Severity),
			Title:       f.Title,
			Evidence:    f.Evidence,
			URL:         target,
			Category:    "access-control",
			CWE:         "CWE-639",
			Confidence:  "high",
			Remediation: f.Remediation,
		})
	}
	return out, nil
}

func runAuditBizLogic(ctx context.Context, target string, client *http.Client) ([]certificate.Finding, bool, error) {
	// Safe zero-config mode: without a caller-provided amount/OTP template we cannot
	// run mutation probes without guessing an endpoint contract. Skip rather than
	// sending arbitrary state-changing payloads.
	_ = ctx
	_ = target
	_ = client
	return nil, false, nil
}

type auditLoadPerf struct {
	P95MS        float64
	P99MS        float64
	ErrorRatePct float64
	AvgRPS       float64
}

func runAuditLoad(ctx context.Context, target string, client *http.Client) (*certificate.Finding, *certificate.Capacity, auditLoadPerf, error) {
	// Bounded, non-configurable mini probe: 8 workers, 5s max, <=50 rps total.
	maxDuration := 5 * time.Second
	deadline := time.Now().Add(maxDuration)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	const workers = 8
	const maxRPS = 50
	interval := time.Second / maxRPS

	var (
		mu        sync.Mutex
		latencies []time.Duration
		total     int64
		errs      int64
		server5xx int64
		tripped   bool
	)
	start := time.Now()
	var wg sync.WaitGroup
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	jobs := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				if ctx.Err() != nil {
					return
				}
				if c := guard.CurrentCircuit(); c != nil && c.Tripped() {
					mu.Lock()
					tripped = true
					mu.Unlock()
					return
				}
				reqStart := time.Now()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
				if err != nil {
					atomic.AddInt64(&total, 1)
					atomic.AddInt64(&errs, 1)
					continue
				}
				resp, err := client.Do(req)
				lat := time.Since(reqStart)
				atomic.AddInt64(&total, 1)
				if err != nil {
					atomic.AddInt64(&errs, 1)
					continue
				}
				_ = resp.Body.Close()
				if resp.StatusCode >= 500 {
					atomic.AddInt64(&server5xx, 1)
					atomic.AddInt64(&errs, 1)
				}
				mu.Lock()
				latencies = append(latencies, lat)
				mu.Unlock()

				// Early stop if error rate > 25% after minimum samples.
				tot := atomic.LoadInt64(&total)
				bad := atomic.LoadInt64(&errs)
				if tot >= 20 && float64(bad)/float64(tot) > 0.25 {
					mu.Lock()
					tripped = true
					mu.Unlock()
					cancel()
					return
				}
			}
		}()
	}

sendLoop:
	for {
		select {
		case <-ctx.Done():
			break sendLoop
		case <-ticker.C:
			mu.Lock()
			stop := tripped
			mu.Unlock()
			if stop {
				break sendLoop
			}
			select {
			case jobs <- struct{}{}:
			default:
			}
		}
	}
	close(jobs)
	wg.Wait()

	elapsed := time.Since(start)
	tot := atomic.LoadInt64(&total)
	bad := atomic.LoadInt64(&errs)
	_ = atomic.LoadInt64(&server5xx)
	rate := 0.0
	if elapsed > 0 {
		rate = float64(tot) / elapsed.Seconds()
	}
	p99 := percentileMS(latencies, 0.99)
	errRate := 0.0
	if tot > 0 {
		errRate = float64(bad) * 100 / float64(tot)
	}

	cap := &certificate.Capacity{
		Source:     "bounded-probe",
		Measured:   true,
		MaxSafeRPS: round2(rate),
		Verdict:    "bounded load probe completed",
	}
	mu.Lock()
	wasTripped := tripped
	mu.Unlock()
	if wasTripped || errRate > 25 {
		cap.CrashRPS = round2(rate)
		cap.Verdict = "bounded probe observed elevated error rate or circuit trip"
	}

	var finding *certificate.Finding
	if errRate > 25 {
		f := certificate.Finding{
			ID:          "LOAD-ERROR-RATE",
			Severity:    "high",
			Title:       "Elevated error rate during bounded load probe",
			Evidence:    fmt.Sprintf("requests=%d errors=%d error_rate=%.1f%% p99=%.1fms duration=%s", tot, bad, errRate, p99, elapsed.Round(time.Millisecond)),
			Category:    "availability",
			CWE:         "CWE-400",
			Confidence:  "medium",
			Remediation: "Investigate capacity limits, timeouts, and upstream saturation; rate-limit and add backpressure.",
		}
		finding = &f
	} else if wasTripped {
		f := certificate.Finding{
			ID:          "LOAD-CIRCUIT-TRIP",
			Severity:    "medium",
			Title:       "Circuit breaker tripped during bounded load probe",
			Evidence:    fmt.Sprintf("requests=%d errors=%d error_rate=%.1f%% p99=%.1fms duration=%s", tot, bad, errRate, p99, elapsed.Round(time.Millisecond)),
			Category:    "availability",
			CWE:         "CWE-400",
			Confidence:  "medium",
			Remediation: "Review rate limits, connection pools, and upstream dependencies under burst traffic.",
		}
		finding = &f
	}
	perf := auditLoadPerf{P95MS: round2(percentileMS(latencies, 0.95)), P99MS: round2(p99), ErrorRatePct: round2(errRate), AvgRPS: round2(rate)}
	return finding, cap, perf, nil
}

func loadOrCreateAuditKey() (*attest.Keypair, error) {
	keyPath := filepath.Join(authz.ConfigHome(), "audit-key.pem")
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load audit signing key: %w", err)
	}
	return kp, nil
}

func latestCertHash() string {
	// Best-effort: find the most recently modified *.json in SIFT_HOME that looks like a certificate.
	home := authz.ConfigHome()
	entries, err := os.ReadDir(home)
	if err != nil {
		return ""
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		cands = append(cands, cand{path: filepath.Join(home, e.Name()), mod: info.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	for _, c := range cands {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			continue
		}
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err != nil {
			continue
		}
		if _, ok := probe["assessment"]; !ok {
			continue
		}
		if _, ok := probe["signature"]; !ok {
			continue
		}
		sum := sha256.Sum256(raw)
		return fmt.Sprintf("%x", sum[:])
	}
	return ""
}

// auditRiskAndGrade turns the finding counts into the certificate's risk value
// (0 best) and its grade. Assessment.RiskScore is a RISK value everywhere the
// certificate layer reads it (AssuranceGrade, the v6 gauges, the PDF), while
// ScoreForFindings is a security score (100 = clean): the inversion happens
// here, once. Feeding the security score to the risk ladder signed a clean
// audit with "grade F · risk 100/100".
func auditRiskAndGrade(counts certificate.Counts) (int, string) {
	risk := 100 - proreport.ScoreForFindings(counts.Critical, counts.High, counts.Medium, counts.Low)
	return risk, certificate.AssuranceGrade(risk)
}

func countFindings(findings []certificate.Finding) certificate.Counts {
	var c certificate.Counts
	for _, f := range findings {
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.Info++
		}
	}
	return c
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "info"
	}
}

func normalizeFindings(in []certificate.Finding) []certificate.Finding {
	out := make([]certificate.Finding, 0, len(in))
	seen := map[string]bool{}
	for i, f := range in {
		f.Severity = normalizeSeverity(f.Severity)
		f.Title = strings.TrimSpace(f.Title)
		f.Evidence = strings.TrimSpace(f.Evidence)
		f.ID = strings.TrimSpace(f.ID)
		if f.ID == "" {
			f.ID = fmt.Sprintf("FIND-%03d", i+1)
		}
		key := strings.ToLower(f.ID + "|" + f.Title + "|" + f.URL)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func confidenceFromFloat(v float64) string {
	switch {
	case v >= 0.9:
		return "high"
	case v >= 0.6:
		return "medium"
	default:
		return "low"
	}
}

func uniqueStringsSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func mustParseHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "target"
	}
	h := u.Hostname()
	if h == "" {
		return "target"
	}
	return h
}

func percentileMS(values []time.Duration, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), values...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(cp[idx].Microseconds()) / 1000.0
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func writeAuditSARIF(certPath, outPath, target string) error {
	b, err := os.ReadFile(certPath) // #nosec G304 -- certPath is an explicit local file path
	if err != nil {
		return err
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(b, &cert); err != nil {
		return err
	}
	findings := make([]sarifexport.Finding, 0, len(cert.Assessment.Findings))
	for _, f := range cert.Assessment.Findings {
		id := f.ID
		if strings.TrimSpace(id) == "" {
			id = "SIFT.AUDIT.FINDING"
		}
		desc := f.Evidence
		if desc == "" {
			desc = f.Impact
		}
		rem := f.Remediation
		if rem == "" {
			rem = f.RemediationSummary
		}
		findings = append(findings, sarifexport.Finding{RuleID: id, Severity: f.Severity, Title: f.Title, Description: desc, Remediation: rem, Location: target})
	}
	doc := sarifexport.Build("sift-audit", "ss-cert-v6", findings)
	return sarifexport.WriteFile(outPath, doc)
}
