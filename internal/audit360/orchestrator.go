package audit360

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/app"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/owasp"
)

// Options configures one audit run.
type Options struct {
	TargetURL    string
	MaxDuration  time.Duration
	DemoStoreURL string
	Mode         string
	Now          func() time.Time

	// DialControl, when set, is installed on every dialer this run creates.
	// The gate uses it to refuse a connection whose resolved peer address was
	// not covered by the authorization decision, closing the gap between a
	// public-target approval and a socket that reaches a private address.
	// Nil keeps the original dial behaviour.
	DialControl func(network, address string, c syscall.RawConn) error

	// SignerKey, when set, is the identity that seals the report. A persistent
	// key makes the seal attributable: a verifier can pin the public key and
	// answer "did this issuer produce this file?", which an ephemeral per-run
	// key cannot — anyone can mint one and sign with it.
	//
	// Nil keeps the legacy behaviour (fresh keypair per run), so callers that do
	// not manage a key still produce a self-consistent report.
	SignerKey *attest.Keypair
	// SignerKeyErr reports why a configured signer key could not be loaded. It
	// is recorded in the report notes instead of being dropped, because a run
	// that silently fell back to an ephemeral key is not attributable.
	SignerKeyErr error
	// Live, when set, receives fine-grained events for a live War Room view:
	// each discovered weakness, each load-ramp point and each seal step. It is
	// best-effort: a slow consumer must never stall the audit.
	Live func(LiveEvent)
}

type progressSink func(stageID, status, detail string, errMsg string)

// Run executes the 4-stage pipeline and returns a sealed report.
// Progress updates are best-effort via sink.
func Run(ctx context.Context, opt Options, sink progressSink) (*Audit360Report, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	start := opt.Now()
	if opt.MaxDuration <= 0 {
		opt.MaxDuration = 25 * time.Second
	}
	if opt.MaxDuration > 30*time.Second {
		opt.MaxDuration = 30 * time.Second
	}
	// Reserve small tail for scoring/sealing.
	deadline := start.Add(opt.MaxDuration)
	budgetCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	// A cancelled parent means the caller no longer wants this run: retention
	// evicted the job, or the process is shutting down. Only ctx is consulted —
	// budgetCtx's own deadline is a normal outcome (a partial report inside the
	// time budget), never a cancellation.
	aborted := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("audit360: run cancelled: %w", err)
		}
		return nil
	}
	if err := aborted(); err != nil {
		return nil, err
	}

	emit := func(stageID, status, detail, errMsg string) {
		if sink != nil {
			sink(stageID, status, detail, errMsg)
		}
	}
	live := func(ev LiveEvent) {
		if opt.Live == nil {
			return
		}
		ev.At = opt.Now()
		opt.Live(ev)
	}
	seenWeaknesses := map[string]bool{}
	weaknessIndex := 0

	notes := []string{
		"Audit executed with no-fabrication policy: metrics shown only when measured; unavailable checks are reported explicitly.",
	}

	// Stage 1: Security scan (lightweight, time-bounded)
	emit(StageScan, StatusRunning, "Scanning headers, TLS/SSL, and OWASP surface...", "")
	secCtx, secCancel := stageContext(budgetCtx, deadline, 8*time.Second, 3*time.Second)
	secFindings, secPartial, secNotes, secUnassessable := runSecurityScan(secCtx, opt.TargetURL, opt.DialControl)
	// Capture the context error before cancel(): after secCancel() the error is
	// always context.Canceled, which would falsely report a timeout.
	secErr := secCtx.Err()
	secCancel()
	notes = append(notes, secNotes...)
	if secErr != nil && len(secFindings) == 0 {
		secPartial = true
		notes = append(notes, "Security scan timed out before producing full evidence.")
	}
	if secPartial {
		emit(StageScan, StatusCompleted, "Security scan completed with partial coverage.", "")
	} else {
		emit(StageScan, StatusCompleted, fmt.Sprintf("Security scan completed (%d findings).", len(secFindings)), "")
	}
	// Stream each discovered path as its own event so the War Room can grow
	// the attack graph one weakness at a time.
	for _, ev := range weaknessEvents(opt.TargetURL, secFindings, seenWeaknesses, &weaknessIndex) {
		live(ev)
	}

	// Stage 2: Breaking point load test (skipped in passive mode)
	// Re-check before spending the largest slice of the budget and before any
	// further traffic is sent.
	if err := aborted(); err != nil {
		emit(StageLoad, StatusFailed, "", err.Error())
		return nil, err
	}
	var load LoadOutcome
	var plannedLoadDurSec, plannedLoadMaxUsers int
	if opt.Mode == ModePassive {
		emit(StageLoad, StatusRunning, "Passive mode: skipping active load test...", "")
		load = LoadOutcome{Skipped: true, Notes: []string{"Passive mode: active load/capacity testing skipped (non-intrusive checks only)."}}
		notes = append(notes, load.Notes...)
		emit(StageLoad, StatusCompleted, "Skipped in passive mode (no active load generated).", "")
	} else {
		emit(StageLoad, StatusRunning, "Ramping load to find safe capacity and breaking point...", "")
		loadBudget := 12 * time.Second
		if rem := time.Until(deadline) - 2*time.Second; rem > 4*time.Second && rem < loadBudget {
			loadBudget = rem
		}
		plannedLoadDurSec, plannedLoadMaxUsers = loadRunConfig(loadBudget)
		loadCtx, loadCancel := stageContext(budgetCtx, deadline, loadBudget, 2*time.Second)
		load = runLoadTest(loadCtx, opt.TargetURL, loadBudget, opt.DialControl, func(p LoadPoint) {
			live(LiveEvent{Type: LiveLoad, Load: &p})
		})
		loadCancel()
		notes = append(notes, load.Notes...)
		load = normalizeLoadOutcome(load)
		switch {
		case load.RejectedByTarget:
			emit(StageLoad, StatusCompleted, fmt.Sprintf("Capacity not measurable: target refused load (%s).", rejectionLabel(load.RejectStatusCode)), "")
		case load.Available:
			if load.Breached {
				emit(StageLoad, StatusCompleted, fmt.Sprintf("Breaking point reached near %d users.", load.BreakingPointUsers), "")
			} else {
				emit(StageLoad, StatusCompleted, "No failure threshold breached within test window.", "")
			}
		default:
			emit(StageLoad, StatusCompleted, "Load test unavailable (target unreachable or not measurable).", "")
		}
	}

	// Stage 3: Resilience scoring/remediation
	emit(StageResilience, StatusRunning, "Calculating security, resilience, capacity, and evidence quality scores...", "")
	breakdown, risk, findings, scoreNotes := ComputeAssessment(secFindings, secPartial, load)
	notes = append(notes, scoreNotes...)
	// The load assessment can add paths the scan did not see; stream only the
	// new ones, numbered after the scan's.
	for _, ev := range weaknessEvents(opt.TargetURL, findings, seenWeaknesses, &weaknessIndex) {
		live(ev)
	}
	if secUnassessable {
		breakdown.Overall = 0
		risk = RiskUnassessable
		notes = append(notes, "Target was unassessable: no observable security/load evidence could be collected, so no resilience score is reported.")
	}
	emit(StageResilience, StatusCompleted, fmt.Sprintf("Scores calculated (overall %d/100, security %d, resilience %d, capacity %d, evidence %d, %s).", breakdown.Overall, breakdown.Security, breakdown.Resilience, breakdown.Capacity, breakdown.EvidenceQuality, risk), "")

	// Stage 4: VPMP sealing
	// A cancelled run must never be sealed: a signature attests that this
	// report is the outcome of a completed audit.
	if err := aborted(); err != nil {
		emit(StageSeal, StatusFailed, "", err.Error())
		return nil, err
	}
	emit(StageSeal, StatusRunning, "Sealing report with VPMP v1-compatible attestation...", "")
	live(sealEvent(SealSigned, SealRunning, "Signing the final report payload…", ""))
	now := opt.Now().UTC()
	testCfg := &TestConfiguration{
		Mode:                  opt.Mode,
		MaxDurationSec:        int(opt.MaxDuration / time.Second),
		RequestedTarget:       opt.TargetURL,
		LoadMaxUsers:          plannedLoadMaxUsers,
		LoadDurationSec:       plannedLoadDurSec,
		LoadProfile:           "linear-ramp",
		SecurityScanEnabled:   true,
		ActiveLoadEnabled:     opt.Mode != ModePassive,
		AuthorizationProvided: opt.Mode == ModeStandard || opt.Mode == ModeAdmin,
	}
	rawHash, rawFmt, _ := ComputeRawEvidenceHash(RawEvidenceInput{
		TargetURL:               opt.TargetURL,
		Mode:                    opt.Mode,
		RequestedMaxDurationSec: int(opt.MaxDuration / time.Second),
		SecurityPartial:         secPartial,
		SecurityFindings:        secFindings,
		Load:                    load,
	})

	rep := &Audit360Report{
		ResilienceScore:            breakdown.Overall,
		RiskLevel:                  risk,
		BreakingPointUsers:         0,
		MaxSafeRPS:                 0,
		Findings:                   findings,
		AttackSurface:              attackSurfaceFor(opt.TargetURL, findings),
		Timestamp:                  now.Format(time.RFC3339),
		TargetURL:                  opt.TargetURL,
		DurationMS:                 opt.Now().Sub(start).Milliseconds(),
		Notes:                      notes,
		BreakingPointReached:       false,
		MaxObservedRPS:             0,
		LoadTestAvailable:          load.Available,
		SecurityScanPartial:        secPartial,
		CapacityBlocked:            load.RejectedByTarget,
		BlockedStatus:              0,
		BlockedSharePct:            0,
		CapacityMeasurementLimited: load.ClientLimited,
		MaxObservedUsers:           0,
		LoadTestSkipped:            load.Skipped,
		Scores:                     &breakdown,
		ScoringVersion:             ScoringVersion,
		TestConfiguration:          testCfg,
		RawEvidenceHash:            rawHash,
		RawEvidenceFormat:          rawFmt,
	}
	switch {
	case load.RejectedByTarget:
		rep.CapacityBlocked = true
		rep.BlockedStatus = load.RejectStatusCode
		share := nonNegFinite(load.RejectSharePct)
		rep.BlockedSharePct = math.Round(share*10) / 10
		rep.BreakingPointReached = false
		rep.BreakingPointUsers = 0
		rep.MaxSafeRPS = 0
		rep.MaxObservedRPS = 0
		rep.MaxObservedUsers = max(0, load.MaxObservedUsers)
	case load.Available:
		rep.BreakingPointReached = load.Breached
		rep.MaxObservedRPS = nonNegFinite(load.MaxObservedRPS)
		rep.MaxObservedUsers = max(0, load.MaxObservedUsers)
		rep.PeakErrorRatePct = nonNegFinite(load.PeakErrorRatePct)
		rep.PeakP99MS = nonNegFinite(load.PeakP99MS)
		rep.BreachReason = strings.TrimSpace(load.BreachReason)
		if load.Breached && load.BreakingPointUsers > 0 {
			rep.BreakingPointUsers = load.BreakingPointUsers
		}
		if load.MaxSafeRPS > 0 {
			rep.MaxSafeRPS = nonNegFinite(load.MaxSafeRPS)
		}
	default:
		// Unavailable/skipped: no fabricated capacity/breach metrics.
		rep.BreakingPointReached = false
		rep.BreakingPointUsers = 0
		rep.MaxSafeRPS = 0
		rep.MaxObservedRPS = 0
		rep.MaxObservedUsers = 0
	}

	rep.CapacitySummary = buildCapacitySummary(*rep)
	// Normalize timing/duration before sealing so attested payload is consistent.
	rep.DurationMS = opt.Now().Sub(start).Milliseconds()
	if rep.DurationMS < 0 {
		rep.DurationMS = 0
		rep.Notes = append(rep.Notes, "Duration normalized to 0ms due to inconsistent clock readings.")
	}
	rep.Notes = append(rep.Notes, RecommendedActionNotes(rep)...)

	// Deep-link every finding to its remediation entry before sealing, so the
	// link is part of the payload a reader verifies rather than UI decoration.
	for i := range rep.Findings {
		canon := rep.Findings[i].Canonical()
		canon.AttachRemediationURL()
		rep.Findings[i].RemediationURL = canon.RemediationURL
	}

	// Seal the finalized report state. The signature/certificate are derived
	// from the payload, so the final returned report must be the exact attested
	// state (no post-seal mutations). To include signer identity context in Notes
	// without drift, generate/sign in-place so the noted public key matches the
	// signing key.
	var sealErr error
	if opt.SignerKeyErr != nil {
		rep.Notes = append(rep.Notes, "Attestation sealing warning: signer key unavailable: "+opt.SignerKeyErr.Error())
	}
	kp, kerr := opt.SignerKey, error(nil)
	if kp == nil {
		kp, kerr = attest.GenerateKeypair()
	}
	if kerr != nil || kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		// Best-effort fallback: preserve a deterministic certificate id bound to
		// the final payload without claiming a cryptographic signature.
		if kerr != nil {
			sealErr = kerr
			rep.Notes = append(rep.Notes, "Attestation sealing warning: "+kerr.Error())
		}
		if payload, perr := canonicalSealPayload(rep); perr != nil {
			rep.CertificateID = "unavailable"
			rep.VPMPSignature = ""
			rep.Notes = append(rep.Notes, "Attestation sealing warning: "+perr.Error())
			if sealErr == nil {
				sealErr = perr
			}
		} else {
			digest := sha256.Sum256(payload)
			rep.CertificateID = hex.EncodeToString(digest[:16])
			rep.VPMPSignature = ""
		}
	} else if _, _, _, serr := SealWithKey(rep, kp); serr != nil {
		// The key was usable but sealing failed (canonicalization or signing).
		// Keep the report usable and say so, rather than emitting a signature
		// that does not check out.
		rep.VPMPSignature = ""
		if strings.TrimSpace(rep.CertificateID) == "" {
			rep.CertificateID = "unavailable"
		}
		rep.Notes = append(rep.Notes, "Attestation sealing warning: "+serr.Error())
		sealErr = serr
	}

	if sealErr != nil && rep.VPMPSignature == "" {
		// Still return completed report; signature unavailable is explicit (no fabrication).
		emit(StageSeal, StatusCompleted, "Report sealed with certificate ID; cryptographic signature unavailable.", sealErr.Error())
		live(sealEvent(SealSigned, SealFailed, "Signature unavailable: "+sealErr.Error(), rep.CertificateID))
	} else {
		emit(StageSeal, StatusCompleted, "VPMP attestation sealed.", "")
		live(sealEvent(SealSigned, SealCompleted, "Certificate "+rep.CertificateID+" signed with Ed25519.", rep.CertificateID))
	}

	return rep, nil
}

func stageContext(parent context.Context, globalDeadline time.Time, want, min time.Duration) (context.Context, context.CancelFunc) {
	if want < min {
		want = min
	}
	rem := time.Until(globalDeadline) - 200*time.Millisecond
	if rem < min {
		rem = min
	}
	if want > rem {
		want = rem
	}
	if want <= 0 {
		want = min
	}
	return context.WithTimeout(parent, want)
}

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

// parseOWASPSeverity splits an OWASP finding's "[severity] title" prefix,
// mirroring the pentest converter. Unprefixed findings are info-level
// observations, not weaknesses.
func parseOWASPSeverity(text string) (sev, title string) {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "[") {
		if end := strings.Index(t, "]"); end > 1 {
			switch s := strings.ToLower(strings.TrimSpace(t[1:end])); s {
			case "critical", "high", "medium", "low", "info":
				return s, strings.TrimSpace(t[end+1:])
			}
		}
	}
	return "info", t
}

func runLoadTest(ctx context.Context, targetURL string, budget time.Duration, control func(network, address string, c syscall.RawConn) error, onPoint func(LoadPoint)) LoadOutcome {
	out := LoadOutcome{Notes: []string{}}
	loadStart := time.Now()
	// A cancelled run must not send its reachability probe: the caller has
	// already withdrawn consent for traffic to this target.
	if err := ctx.Err(); err != nil {
		out.Notes = append(out.Notes, "Load test skipped: run context was cancelled before any traffic was sent.")
		return out
	}
	if _, _, _, err := ParseTargetHostPort(targetURL); err != nil {
		out.Notes = append(out.Notes, "Load test skipped: invalid target URL.")
		return out
	}

	// Quick reachability probe (no fabricated metrics if unreachable).
	if !probeReachableContext(ctx, targetURL, 1500*time.Millisecond, control) {
		out.Notes = append(out.Notes, "Load test unavailable: target not reachable from this environment.")
		return out
	}

	durSec, maxUsers := loadRunConfig(budget)
	sc := &config.Scenario{
		Name:    "Sift 360° Breaking Point",
		BaseURL: targetURL,
		Profile: config.Profile{
			Type:     config.ProfileLinearRamp,
			Users:    maxUsers,
			Duration: durSec,
			RampUp:   durSec,
			Timeout:  5,
		},
		Steps: []config.Step{{
			Name:   "GET /",
			Method: "GET",
			URL:    "/",
		}},
	}
	if err := sc.Normalize(); err != nil {
		out.Notes = append(out.Notes, "Load test unavailable: scenario setup error: "+err.Error())
		return out
	}

	eng, err := engine.NewWithControl(sc, control)
	if err != nil {
		out.Notes = append(out.Notes, "Load test unavailable: engine init error: "+err.Error())
		return out
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type runRes struct{ err error }
	done := make(chan runRes, 1)
	go func() {
		_, err := eng.Run(runCtx, engine.RunOptions{Quiet: true})
		done <- runRes{err: err}
	}()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	var (
		lastSafeRPS      float64
		breached         bool
		breachUsers      int
		breachReason     string
		peakRPS          float64
		peakUsers        int
		peakErr          float64
		peakP99          float64
		haveTelemetry    bool
		rejected         bool
		rejectCode       int
		rejectShare      float64
		clientLimited    bool
		clientLimitShare float64
	)

	capture := func(final bool) {
		tel := eng.Telemetry()
		if tel == nil {
			return
		}
		haveTelemetry = true
		users := int(tel.ActiveUsers.Load())
		rps := tel.RPS()
		total := tel.TotalRequests()
		errs := tel.TotalErrors()
		errPct := 0.0
		if total > 0 {
			errPct = (float64(errs) / float64(total)) * 100.0
		}
		p99ms := 0.0
		if tel.Overall != nil {
			p99ms = float64(tel.Overall.Latency.Percentile(0.99)) / float64(time.Millisecond)
		}

		if rps > peakRPS {
			peakRPS = rps
		}
		if users > peakUsers {
			peakUsers = users
		}
		if errPct > peakErr {
			peakErr = errPct
		}
		if p99ms > peakP99 {
			peakP99 = p99ms
		}

		if total >= 5 && errPct <= 5.0 && p99ms <= 2000 {
			lastSafeRPS = rps
		}

		// A target that rejects the load (403/401/407/429) makes error-rate and
		// latency-based breach detection meaningless: the probe would be measuring
		// the access gate, not the service. Detect dominance and stop early.
		if code, share := dominantRejection(tel.StatusCodes()); code != 0 {
			rejected = true
			rejectCode = code
			rejectShare = share
		}
		if cl, share := detectClientLimited(tel, total, errPct); cl {
			clientLimited = true
			clientLimitShare = share
		}

		if !rejected && !clientLimited && !breached && total >= 10 && users >= 1 && (errPct > 5.0 || p99ms > 2000) {
			breached = true
			breachUsers = users
			reasons := []string{}
			if errPct > 5.0 {
				reasons = append(reasons, fmt.Sprintf("error rate %.2f%% > 5%%", errPct))
			}
			if p99ms > 2000 {
				reasons = append(reasons, fmt.Sprintf("p99 %.0fms > 2000ms", p99ms))
			}
			breachReason = strings.Join(reasons, " and ")
			if !final {
				cancel() // stop load generation promptly
			}
		}

		if onPoint != nil {
			onPoint(loadPoint(time.Since(loadStart), users, rps, p99ms, errPct, total, breached))
		}

		// Rejection confirmed by a meaningful sample: stop the ramp. A target that
		// answers 403 to everything gives no capacity signal, and continuing only
		// floods it with rejected requests.
		if rejected && total >= 100 && !final {
			cancel()
		}
	}

	finalize := func(r runRes) LoadOutcome {
		capture(true)
		if !haveTelemetry && r.err != nil {
			out.Notes = append(out.Notes, "Load test unavailable: "+r.err.Error())
			return out
		}
		out.Available = haveTelemetry || (r.err == nil)
		out.Breached = breached
		out.BreakingPointUsers = breachUsers
		out.MaxSafeRPS = lastSafeRPS
		out.MaxObservedRPS = peakRPS
		out.MaxObservedUsers = peakUsers
		out.PeakErrorRatePct = peakErr
		out.PeakP99MS = peakP99
		out.BreachReason = breachReason
		if rejected {
			// The ramp measured the access gate, not service capacity. Do not
			// report breach or throughput numbers derived from rejected requests.
			out.Breached = false
			out.RejectedByTarget = true
			out.RejectStatusCode = rejectCode
			out.RejectSharePct = rejectShare
			out.BreakingPointUsers = 0
			out.MaxSafeRPS = 0
			out.MaxObservedRPS = 0
			out.BreachReason = ""
			out.Notes = append(out.Notes, fmt.Sprintf(
				"Capacity not measurable: the target answered %s to %.0f%% of requests during the ramp, so the probe measured the access gate instead of service capacity.",
				rejectionLabel(rejectCode), rejectShare))
			return out
		}
		if clientLimited {
			out.Breached = false
			out.ClientLimited = true
			out.ClientLimitSharePct = clientLimitShare
			out.BreakingPointUsers = 0
			out.MaxSafeRPS = 0
			out.MaxObservedRPS = 0
			out.MaxObservedUsers = 0
			out.PeakErrorRatePct = 0
			out.PeakP99MS = 0
			out.BreachReason = ""
			out.Notes = append(out.Notes, fmt.Sprintf(
				"Capacity not reliably measurable: %.0f%% of observed errors were runner/network-side timeout/transport failures with no reliable target-side capacity signal. Target-attributed breach/capacity suppressed.",
				clientLimitShare))
			return out
		}
		switch {
		case !out.Available:
			out.Notes = append(out.Notes, "Load test did not produce measurable telemetry.")
		case !out.Breached:
			out.Notes = append(out.Notes, "Linear-ramp load test completed without breaching failure thresholds (error rate <= 5% and p99 <= 2000ms) within the time window.")
		default:
			out.Notes = append(out.Notes, "Linear-ramp load runner reused; breach detection based on live telemetry thresholds.")
		}
		return out
	}

	for {
		select {
		case r := <-done:
			return finalize(r)
		case <-ticker.C:
			capture(false)
		case <-ctx.Done():
			cancel()
			// Ensure the engine goroutine has completed before returning so
			// cancellation does not leak a stuck sampler/worker path.
			select {
			case r := <-done:
				return finalize(r)
			case <-time.After(3 * time.Second):
				capture(true)
				out.Notes = append(out.Notes, "Load test cancelled: engine did not drain within grace period.")
				return out
			}
		}
	}
}

// rejectionStatuses are the HTTP statuses a target uses to refuse or throttle
// load. When one of them dominates the responses, the ramp measured an access
// gate rather than service capacity.
var rejectionStatuses = []int{403, 401, 407, 429}

func detectClientLimited(tel interface {
	Errors() map[string]uint64
	StatusCodes() map[int]uint64
	TotalErrors() uint64
}, totalReq uint64, errPct float64) (bool, float64) {
	// Keep the sample gate aligned with breach detection (>=10) so short
	// timeout storms are not mislabeled as target-side breaches.
	if tel == nil || totalReq < 10 || errPct < 5.0 {
		return false, 0
	}
	errs := tel.Errors()
	totalErrs := tel.TotalErrors()
	if totalErrs == 0 {
		return false, 0
	}
	// Prefer timeout-dominant classification. Connection refused/reset can be a
	// real target overload symptom; classifying it as client-limited hides
	// breakage. Timeouts are the clearest runner/network measurement limit.
	timeouts := errs["timeout"]
	share := float64(timeouts) / float64(totalErrs) * 100
	if share < 70.0 {
		// Fallback: generic transport "error" (no response object) with no 5xx and
		// no successful status evidence can also indicate runner-side failure.
		generic := errs["error"]
		genericShare := float64(generic) / float64(totalErrs) * 100
		if genericShare < 90.0 {
			return false, 0
		}
		share = genericShare
	}
	// If server 5xx responses are significant, this looks target-side, not client-limited.
	var fiveXX uint64
	var successful uint64
	for code, n := range tel.StatusCodes() {
		if code >= 500 && code <= 599 {
			fiveXX += n
		}
		if code >= 200 && code <= 399 {
			successful += n
		}
	}
	if totalReq > 0 && float64(fiveXX)/float64(totalReq)*100 >= 20.0 {
		return false, 0
	}
	// If we saw sustained successful responses but also transport failures, treat
	// as target-side degradation/overload, not client measurement limit.
	if totalReq > 0 && float64(successful)/float64(totalReq)*100 >= 20.0 {
		return false, 0
	}
	return true, share
}

// dominantRejection reports the dominant load-rejection status code and its
// share of all recorded responses (in percent). It returns (0, 0) when no
// rejection status reaches the 70% dominance threshold.
func dominantRejection(codes map[int]uint64) (int, float64) {
	var total uint64
	for _, n := range codes {
		total += n
	}
	if total == 0 {
		return 0, 0
	}
	for _, code := range rejectionStatuses {
		if n := codes[code]; n > 0 {
			share := float64(n) / float64(total) * 100
			if share >= 70.0 {
				return code, share
			}
		}
	}
	return 0, 0
}

// rejectionLabel turns a rejection status code into a human-readable phrase.
func rejectionLabel(code int) string {
	switch code {
	case 403:
		return "HTTP 403 (access denied)"
	case 401:
		return "HTTP 401 (authentication required)"
	case 407:
		return "HTTP 407 (proxy authentication required)"
	case 429:
		return "HTTP 429 (rate limited)"
	default:
		return fmt.Sprintf("HTTP %d", code)
	}
}

// probeReachable is the context-free form used by callers that do not track a
// run lifecycle (and by tests). Production callers must use probeReachableContext
// so a cancelled run cannot dial the target.
func probeReachable(targetURL string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) bool {
	return probeReachableContext(context.Background(), targetURL, timeout, control)
}

func probeReachableContext(ctx context.Context, targetURL string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) bool {
	if ctx.Err() != nil {
		return false
	}
	host, port, _, err := ParseTargetHostPort(targetURL)
	if err != nil {
		return false
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := net.Dialer{Timeout: timeout, Control: control}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ValidateStartRequest enforces API safety constraints.
// adminBypass allows running in admin mode without explicit authorization
// confirmation (trusted/local operator or server-verified admin context).
func ValidateStartRequest(req StartRequest, demoStoreURL string, adminBypass bool) (target string, maxDur time.Duration, mode string, err error) {
	mode = strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case "", ModeStandard:
		mode = ModeStandard
	case ModePassive, ModeAdmin:
		// ok
	default:
		return "", 0, "", fmt.Errorf("mode must be one of: passive, standard, admin")
	}
	if mode == ModeAdmin && !adminBypass {
		return "", 0, "", fmt.Errorf("admin mode is not permitted for this session")
	}
	if mode == ModeStandard && !req.Authorized {
		return "", 0, "", fmt.Errorf("standard mode requires authorization confirmation: enable 'I am authorized to test this target' or switch to Passive mode")
	}
	// Passive mode performs non-intrusive checks only; explicit authorization is
	// not required. Admin mode may run without the checkbox when permitted.

	target = strings.TrimSpace(req.TargetURL)
	if target == "" {
		return "", 0, "", fmt.Errorf("target_url is required")
	}
	if len(target) > 2048 {
		return "", 0, "", fmt.Errorf("target_url is too long (max 2048 characters)")
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, perr := url.Parse(target)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", 0, "", fmt.Errorf("target_url must be a valid http(s) URL without credentials")
	}
	// Shape only: any well-formed http(s) URL parses here. Authorization is a
	// separate decision the caller makes before starting a run — the dashboard
	// applies the same authz gate as the CLI (metadata closed, private ranges
	// need a rule) in handleAudit360Start.
	_ = demoStoreURL // retained for API compatibility; demo-store matching no longer required

	sec := req.MaxDurationSec
	if sec <= 0 {
		sec = 25
	}
	if sec < 10 {
		sec = 10
	}
	if sec > 30 {
		sec = 30
	}
	maxDur = time.Duration(sec) * time.Second
	return target, maxDur, mode, nil
}

// loadRunConfig returns the deterministic duration/users configuration used by
// the linear-ramp load runner for a given budget. This keeps executed test
// configuration and report metadata consistent with the actual runner behavior.
func loadRunConfig(budget time.Duration) (durSec, maxUsers int) {
	durSec = int(math.Max(6, math.Min(budget.Seconds(), 20)))
	maxUsers = 600
	if durSec >= 15 {
		maxUsers = 1000
	}
	return durSec, maxUsers
}

func normalizeLoadOutcome(s LoadOutcome) LoadOutcome {
	s.MaxSafeRPS = nonNegFinite(s.MaxSafeRPS)
	s.MaxObservedRPS = nonNegFinite(s.MaxObservedRPS)
	if s.MaxObservedUsers < 0 {
		s.MaxObservedUsers = 0
	}
	s.PeakErrorRatePct = nonNegFinite(s.PeakErrorRatePct)
	s.PeakP99MS = nonNegFinite(s.PeakP99MS)
	s.RejectSharePct = nonNegFinite(s.RejectSharePct)
	s.ClientLimitSharePct = nonNegFinite(s.ClientLimitSharePct)
	if s.BreakingPointUsers < 0 {
		s.BreakingPointUsers = 0
	}
	return s
}

func buildCapacitySummary(rep Audit360Report) string {
	switch {
	case rep.CapacityBlocked:
		return fmt.Sprintf("Capacity could not be measured: target blocked audit traffic (HTTP %d, %.1f%% blocked). No freeze/crash threshold claimed.", rep.BlockedStatus, rep.BlockedSharePct)
	case rep.LoadTestSkipped:
		return "Capacity prediction/measurement not run (load stage skipped). Run a load test or full 360 audit to estimate safe RPS and freeze/overload point."
	case !rep.LoadTestAvailable:
		return "Capacity measurement unavailable. Run a load test to estimate safe RPS and when the system may slow down, freeze, or return errors."
	case rep.CapacityMeasurementLimited:
		if rep.MaxObservedRPS > 0 {
			return fmt.Sprintf("Capacity measurement limited (no breaking point confirmed). Peak observed: %.0f RPS, %d users, p99 %.0f ms, errors %.2f%%. System may freeze/overload beyond observed range.", rep.MaxObservedRPS, rep.MaxObservedUsers, rep.PeakP99MS, rep.PeakErrorRatePct)
		}
		return "Capacity measurement limited. No reliable freeze/overload threshold confirmed."
	case rep.BreakingPointReached && rep.BreakingPointUsers > 0:
		if rep.MaxSafeRPS > 0 {
			return fmt.Sprintf("Breaking point reached around %d users. Estimated safe capacity: %.0f RPS. Above this range the system may slow down, freeze, or return errors.", rep.BreakingPointUsers, rep.MaxSafeRPS)
		}
		return fmt.Sprintf("Breaking point reached around %d users. Above this range the system may slow down, freeze, or return errors.", rep.BreakingPointUsers)
	case rep.MaxSafeRPS > 0:
		return fmt.Sprintf("Breaking point not reached within test limits. Estimated safe capacity: %.0f RPS (observed peak %.0f RPS).", rep.MaxSafeRPS, rep.MaxObservedRPS)
	case rep.MaxObservedRPS > 0:
		return fmt.Sprintf("Breaking point not reached within test limits. Observed peak: %.0f RPS at %d users (p99 %.0f ms, errors %.2f%%).", rep.MaxObservedRPS, rep.MaxObservedUsers, rep.PeakP99MS, rep.PeakErrorRatePct)
	default:
		return "Capacity summary unavailable."
	}
}
