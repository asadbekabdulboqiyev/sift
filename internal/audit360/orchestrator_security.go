package audit360

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/app"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/owasp"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

// orchestrator_security.go - the security stage: the deep scan, converting
// its result into findings with per-header remediation and impact, and the
// lightweight OWASP stage. The run pipeline stays in orchestrator.go.

func runSecurityScan(ctx context.Context, targetURL string, control func(network, address string, c syscall.RawConn) error) ([]Finding, bool, []string, bool) {
	var findings []Finding
	var notes []string
	partial := false

	host, port, scheme, err := ParseTargetHostPort(targetURL)
	if err != nil {
		return []Finding{{
			Title:         "Invalid target URL for security scan",
			Severity:      "medium",
			ImpactSummary: "The target address could not be parsed, so automated security checks could not run.",
			Remediation:   "Provide a valid http:// or https:// URL (for example the local demo store).",
			Evidence:      "Target parsing failed for provided URL: " + err.Error(),
			Source:        "security_scan",
		}}, true, []string{"Security scan skipped: invalid target URL."}, true
	}

	// Cancellation means the caller no longer wants this run (retention eviction,
	// shutdown, user abort). Check before starting any traffic: launching the
	// scanner goroutine and dialing the target after this point would send
	// packets the caller already withdrew consent for. Run() rejects a cancelled
	// run before it can be scored or sealed.
	if err := ctx.Err(); err != nil {
		return nil, true, []string{"Security scan skipped: run context was cancelled before any traffic was sent."}, true
	}

	// 1) Core scan (TLS/HTTP/WAF/security headers) - reuse existing scanner.
	scanCh := make(chan *scanner.ScanResult, 1)
	go func() {
		// Re-check after scheduling: cancellation may have landed between the
		// caller's check above and this goroutine actually running.
		if ctx.Err() != nil {
			scanCh <- nil
			return
		}
		res, _ := scanner.ScanWithControl(host, port, control)
		scanCh <- res
	}()
	var scanRes *scanner.ScanResult
	select {
	case scanRes = <-scanCh:
	case <-ctx.Done():
		partial = true
		notes = append(notes, "Core security scan did not complete within the time budget.")
	}

	hasObservableSecurityEvidence := false
	targetReachable := false
	dialAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := net.Dialer{Timeout: 2 * time.Second, Control: control}
	if conn, derr := dialer.DialContext(ctx, "tcp", dialAddr); derr == nil {
		targetReachable = true
		_ = conn.Close()
	}

	if scanRes != nil {
		if scanRes.HTTP != nil || scanRes.Security != nil || len(scanRes.Vulns) > 0 {
			hasObservableSecurityEvidence = true
		}
		if scanRes.TLS != nil {
			if strings.TrimSpace(scanRes.TLS.Version) != "" || scanRes.TLS.Certificate != nil || scanRes.TLS.HasHSTS ||
				len(scanRes.TLS.SupportedVersions) > 0 || len(scanRes.TLS.SupportedCiphers) > 0 || len(scanRes.TLS.Vulnerabilities) > 0 {
				hasObservableSecurityEvidence = true
			}
		}
		// If target was reachable, consider scan execution as evidence attempt even
		// when no weaknesses/findings were reported by completed checks.
		if targetReachable {
			hasObservableSecurityEvidence = true
		}
		// If the target was unreachable or produced no usable evidence, treat as partial.
		if !hasObservableSecurityEvidence {
			partial = true
			notes = append(notes, "Core security scan produced no observable security evidence (target likely unreachable or refusing connections).")
		}
		findings = append(findings, findingsFromScanResult(scanRes, scheme)...)
	} else {
		partial = true
		if targetReachable {
			hasObservableSecurityEvidence = true
		}
		notes = append(notes, "Core security scan returned no results (target unreachable or scan failed).")
	}

	// 2) Lightweight OWASP/passive checks (safe categories only; non-intrusive).
	owaspFindings, owaspPartial, owaspNote := runLightweightOWASP(ctx, targetURL, control)
	if owaspNote != "" {
		notes = append(notes, owaspNote)
	}
	partial = partial || owaspPartial
	findings = append(findings, owaspFindings...)
	if len(owaspFindings) > 0 {
		hasObservableSecurityEvidence = true
	}

	// If we could not collect any observable security evidence (common for
	// unreachable/unknown targets), report this explicitly so scoring does not
	// treat "no findings observed" as a verified secure posture.
	switch {
	case !hasObservableSecurityEvidence:
		partial = true
		if len(findings) == 0 {
			findings = append(findings, Finding{
				Title:         "Target unreachable or unassessable — security posture could not be verified",
				Severity:      "high",
				ImpactSummary: "The target did not produce observable security evidence, so its security posture remains unverified.",
				Remediation:   "Verify the target URL, DNS, network reachability, and that the service is running and accessible from this environment, then rerun the audit.",
				Evidence:      "No observable TLS/HTTP/security-header/OWASP evidence could be collected from the target during the security scan.",
				Source:        "security_scan",
			})
		}
	case len(findings) == 0 && partial:
		// Partial evidence with no specific findings: keep partial state; no
		// synthetic weakness added beyond coverage handling.
		notes = append(notes, "Security scan completed with partial evidence and no specific weaknesses reported by completed checks.")
	}
	// A complete scan that observed evidence and found nothing is a valid
	// "no issues found by executed checks" outcome; nothing to add.

	findings = dedupeFindings(findings)
	unassessable := !hasObservableSecurityEvidence
	return findings, partial, notes, unassessable
}

func findingsFromScanResult(res *scanner.ScanResult, scheme string) []Finding {
	if res == nil {
		return nil
	}
	var out []Finding

	if res.Security != nil {
		for _, d := range res.Security.Details {
			st := strings.ToLower(strings.TrimSpace(d.Status))
			if st != "missing" && st != "weak" {
				continue
			}
			sev := "medium"
			if st == "weak" {
				sev = "medium"
			}
			header := strings.TrimSpace(d.Header)
			if header == "" {
				header = "security header"
			}
			statusWord := "Misconfigured"
			switch st {
			case "missing":
				statusWord = "Missing"
			case "weak":
				statusWord = "Weak"
			}
			title := fmt.Sprintf("%s security header: %s", statusWord, header)
			rem := strings.TrimSpace(d.Message)
			if rem == "" {
				rem = headerSpecificRemediation(header)
			}
			impact := headerImpact(header, st)
			evidence := fmt.Sprintf("Security header check for %q returned status=%q.", header, st)
			if strings.TrimSpace(d.Value) != "" {
				evidence += " Observed value: " + strings.TrimSpace(d.Value) + "."
			}
			if strings.TrimSpace(d.Message) != "" {
				evidence += " Scanner note: " + strings.TrimSpace(d.Message) + "."
			}
			out = append(out, Finding{
				Title:         title,
				Severity:      sev,
				ImpactSummary: impact,
				Remediation:   rem,
				Evidence:      evidence,
				Source:        "security_scan",
			})
		}
		// Report each missing header explicitly (full breakdown), even if not
		// already represented in Details by a specific implementation.
		for _, h := range res.Security.MissingHeaders {
			header := strings.TrimSpace(h)
			if header == "" {
				continue
			}
			out = append(out, Finding{
				Title:         "Missing security header: " + header,
				Severity:      "medium",
				ImpactSummary: headerImpact(header, "missing"),
				Remediation:   headerSpecificRemediation(header),
				Evidence:      fmt.Sprintf("Header %q was not observed in the HTTP response.", header),
				Source:        "security_scan",
			})
		}
	}

	if res.TLS != nil {
		for _, v := range res.TLS.Vulnerabilities {
			issue := strings.TrimSpace(v)
			if issue == "" {
				continue
			}
			out = append(out, Finding{
				Title:         "TLS/SSL weakness: " + issue,
				Severity:      "high",
				ImpactSummary: "Weak or misconfigured TLS can expose traffic to interception, downgrade, or confidentiality/integrity risks.",
				Remediation:   "Remediate the reported TLS issue: " + issue + ". Disable weak protocols/ciphers/features and use modern TLS configuration.",
				Evidence:      "TLS scan reported: " + issue,
				Source:        "security_scan",
			})
		}
		if res.TLS.Certificate != nil && res.TLS.Certificate.IsExpired {
			ev := "TLS certificate reported as expired by scan."
			if !res.TLS.Certificate.NotAfter.IsZero() {
				ev += " NotAfter=" + res.TLS.Certificate.NotAfter.Format(time.RFC3339) + "."
			}
			out = append(out, Finding{
				Title:         "Expired TLS certificate",
				Severity:      "critical",
				ImpactSummary: "Users and clients may distrust or block connections; expired certificates undermine transport trust.",
				Remediation:   "Renew and deploy a valid TLS certificate before production exposure and ensure automated renewal/monitoring.",
				Evidence:      ev,
				Source:        "security_scan",
			})
		}
		if res.TLS.Certificate != nil && res.TLS.Certificate.IsSelfSigned && strings.EqualFold(scheme, "https") {
			ev := "TLS certificate reported as self-signed by scan."
			if strings.TrimSpace(res.TLS.Certificate.Subject) != "" {
				ev += " Subject=" + strings.TrimSpace(res.TLS.Certificate.Subject) + "."
			}
			out = append(out, Finding{
				Title:         "Self-signed TLS certificate",
				Severity:      "medium",
				ImpactSummary: "Self-signed certificates can trigger trust warnings and weaken assurance for users and integrations.",
				Remediation:   "Use a certificate issued by a trusted CA for production endpoints.",
				Evidence:      ev,
				Source:        "security_scan",
			})
		}
		if strings.EqualFold(scheme, "https") && !res.TLS.HasHSTS {
			out = append(out, Finding{
				Title:         "Missing HSTS policy on HTTPS endpoint",
				Severity:      "medium",
				ImpactSummary: "Without HSTS, browsers may be more exposed to downgrade or insecure-first connection attempts.",
				Remediation:   "Enable HTTP Strict Transport Security (HSTS) with an appropriate max-age and staged rollout plan.",
				Evidence:      "HTTPS target scanned but HSTS header/policy was not detected.",
				Source:        "security_scan",
			})
		}
		if strings.EqualFold(scheme, "https") && strings.TrimSpace(res.TLS.Version) != "" {
			switch strings.TrimSpace(res.TLS.Version) {
			case "TLS 1.0", "TLS 1.1":
				out = append(out, Finding{
					Title:         "Deprecated TLS protocol version in use: " + strings.TrimSpace(res.TLS.Version),
					Severity:      "high",
					ImpactSummary: "Deprecated TLS versions weaken transport security and may be vulnerable to known protocol weaknesses.",
					Remediation:   "Disable TLS 1.0/1.1 and enforce TLS 1.2+ (prefer TLS 1.3) with modern cipher suites.",
					Evidence:      "Negotiated/observed TLS version: " + strings.TrimSpace(res.TLS.Version) + ".",
					Source:        "security_scan",
				})
			}
		}
	}

	if res.HTTP != nil {
		if s := strings.TrimSpace(res.HTTP.Server); s != "" {
			out = append(out, Finding{
				Title:         "Server version/banner disclosure",
				Severity:      "low",
				ImpactSummary: "Exposed server software/version details can help attackers fingerprint the stack and target known issues.",
				Remediation:   "Minimize or remove detailed Server header/banner information where possible.",
				Evidence:      "Observed Server header: " + s,
				Source:        "security_scan",
			})
		}
		if s := strings.TrimSpace(res.HTTP.XPoweredBy); s != "" {
			out = append(out, Finding{
				Title:         "Technology stack disclosure (X-Powered-By)",
				Severity:      "low",
				ImpactSummary: "Framework/runtime disclosure can aid fingerprinting and targeted exploitation attempts.",
				Remediation:   "Disable or mask X-Powered-By and similar technology-identifying headers.",
				Evidence:      "Observed X-Powered-By header: " + s,
				Source:        "security_scan",
			})
		}
		if res.HTTP.CORS != nil && res.HTTP.CORS.IsPermissive {
			origin := strings.TrimSpace(res.HTTP.CORS.AllowOrigin)
			if origin == "" {
				origin = "*"
			}
			out = append(out, Finding{
				Title:         "Permissive CORS configuration detected",
				Severity:      "medium",
				ImpactSummary: "Overly permissive CORS can expose responses to untrusted origins and increase risk for sensitive endpoints.",
				Remediation:   "Restrict Access-Control-Allow-Origin to trusted origins and avoid wildcard or reflective policies for sensitive responses.",
				Evidence:      "Observed permissive CORS policy (Allow-Origin=" + origin + ").",
				Source:        "security_scan",
			})
		}
	}

	for _, v := range res.Vulns {
		rem := strings.TrimSpace(v.Remediation)
		if rem == "" {
			rem = "Apply the recommended fix for this vulnerability and retest."
		}
		impact := strings.TrimSpace(v.Description)
		if impact == "" {
			impact = defaultImpact(v.Severity)
		}
		ev := strings.TrimSpace(v.Description)
		title := strings.TrimSpace(v.Title)
		if title == "" {
			title = "Reported security weakness"
		}
		if ev == "" {
			ev = "Reported by scanner finding: " + title
		}
		if strings.TrimSpace(v.ID) != "" {
			ev = "Finding ID " + strings.TrimSpace(v.ID) + ": " + ev
		}
		out = append(out, Finding{
			Title:         title,
			Severity:      normalizeSeverity(v.Severity),
			ImpactSummary: impact,
			Remediation:   rem,
			Evidence:      ev,
			Source:        "security_scan",
		})
	}

	return out
}

func headerSpecificRemediation(header string) string {
	switch strings.ToLower(strings.TrimSpace(header)) {
	case "strict-transport-security":
		return "Enable HSTS (Strict-Transport-Security) with an appropriate max-age, includeSubDomains where safe, and a staged rollout plan."
	case "content-security-policy":
		return "Define and deploy a Content-Security-Policy tailored to the application to reduce XSS and content injection risk."
	case "x-frame-options":
		return "Set X-Frame-Options (or CSP frame-ancestors) to prevent clickjacking on sensitive pages."
	case "x-content-type-options":
		return "Set X-Content-Type-Options: nosniff to prevent MIME type sniffing."
	case "referrer-policy":
		return "Set a restrictive Referrer-Policy to limit leakage of sensitive URL data to third parties."
	case "permissions-policy":
		return "Set Permissions-Policy to explicitly restrict browser features not required by the application."
	default:
		return "Configure the recommended security header according to application requirements and security best practices."
	}
}

func headerImpact(header, status string) string {
	h := strings.ToLower(strings.TrimSpace(header))
	st := strings.ToLower(strings.TrimSpace(status))
	base := "Missing or weak security headers can weaken browser-side protections."
	switch h {
	case "strict-transport-security":
		base = "Without effective HSTS, clients may be more exposed to downgrade or insecure-first connection attempts."
	case "content-security-policy":
		base = "Without an effective CSP, browsers have less protection against XSS and content injection attacks."
	case "x-frame-options":
		base = "Without clickjacking protection, sensitive pages may be embedded in malicious frames."
	case "x-content-type-options":
		base = "Without MIME sniffing protection, browsers may interpret responses unsafely."
	case "referrer-policy":
		base = "A weak or missing referrer policy can leak sensitive URL information to third parties."
	case "permissions-policy":
		base = "Without a restrictive permissions policy, unnecessary browser features may remain available to page content."
	}
	if st == "weak" {
		return base + " The current configuration is weak and should be hardened."
	}
	return base
}

func runLightweightOWASP(ctx context.Context, targetURL string, control func(network, address string, c syscall.RawConn) error) ([]Finding, bool, string) {
	// Run the passive OWASP categories for real, through a non-intrusive
	// Guard — the same wiring the pentest passive path uses. This stage
	// previously returned a stub report (every category NOT TESTED, zero
	// findings) without probing anything, so a 360° report could score a
	// target 79/Moderate with a single capacity finding while the pentest
	// on the same target reported the redirect/cookie/rate-limit
	// weaknesses at F/24. Intrusive categories (A03/A05/A07/A10) stay
	// behind the gate's intrusive opt-in, which this Guard does not grant:
	// they come back NOT TESTED instead of probing.
	host, _, _, err := ParseTargetHostPort(targetURL)
	if err != nil {
		return nil, true, "Lightweight OWASP stage skipped: invalid target URL."
	}
	// Baseline response-fingerprinting (status + body entropy + structural diff)
	// before vuln/logic checks: noisy endpoints make differential findings
	// unreliable, so fail closed to avoid false positives.
	if noisy, reason := baselineNoisyForURL(ctx, targetURL, control); noisy {
		return nil, true, "Lightweight OWASP stage skipped: baseline response is noisy (" + reason + ")."
	}
	guard, err := scanner.NewGuard(scanner.GuardConfig{
		Allow:       []string{host},
		Intrusive:   false, // 360° lightweight stage never sends payloads
		RPS:         50,
		MaxRequests: 400,
		Timeout:     5 * time.Second,
		DialControl: control,
	})
	if err != nil {
		return nil, true, "Lightweight OWASP stage skipped: invalid probe policy."
	}
	// Shared bound-checker wiring (internal/app): Requester + dial control
	// from the guard just built above (which carries `control`).
	checker := app.NewBoundOWASPChecker(targetURL, guard)

	done := make(chan *owasp.OWASPReport, 1)
	go func() { done <- checker.CheckAll() }()
	var rep *owasp.OWASPReport
	select {
	case rep = <-done:
	case <-ctx.Done():
		return nil, true, "Lightweight OWASP stage did not complete within the time budget."
	}

	passive := []string{"A01", "A02", "A04", "A06", "A08", "A09"}
	var findings []Finding
	partial := false
	for _, id := range passive {
		cat := rep.Categories[id]
		if cat == nil || cat.Status == "NOT TESTED" {
			partial = true
			continue
		}
		for i, text := range cat.Findings {
			sev, title := parseOWASPSeverity(text)
			rem := ""
			if i < len(cat.Remediation) {
				rem = strings.TrimSpace(cat.Remediation[i])
			}
			evidence := strings.TrimSpace(text)
			if i < len(cat.FindingsEvidence) && strings.TrimSpace(cat.FindingsEvidence[i]) != "" {
				evidence = strings.TrimSpace(cat.FindingsEvidence[i])
			}
			findings = append(findings, Finding{
				Title:         title,
				Severity:      sev,
				ImpactSummary: "Weakness identified in " + id + " (" + cat.Name + ") during the passive OWASP stage; review and remediate based on the observed evidence.",
				Remediation:   rem,
				Evidence:      evidence,
				Source:        "owasp",
			})
		}
	}
	return findings, partial, "Lightweight OWASP stage ran the passive categories (A01/A02/A04/A06/A08/A09) through the safety gate; intrusive categories were not run in this audit stage."
}

// parseOWASPSeverity splits an OWASP finding's "[severity] title" prefix.
// Delegates to the shared definition (internal/shared) — the pentest
// converter uses the same function, so the two surfaces cannot drift.
func parseOWASPSeverity(text string) (sev, title string) {
	return shared.ParseOWASPSeverity(text)
}
