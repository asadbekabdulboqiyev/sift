package audit360

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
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
	// Signer, when set, seals the report through a remote or hardware
	// identity (Vault Transit, PKCS#11, ...) and takes precedence over
	// SignerKey. The v1 report format is Ed25519-only, so the signer must
	// expose an Ed25519 public key.
	Signer attest.Signer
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
	// One issue, one row: the header details, the missing-header list and the
	// derived vulnerabilities overlap.
	secFindings = dedupeFindings(secFindings)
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
	if opt.Signer != nil {
		// Enterprise identity: the private key never enters this process.
		if _, _, _, serr := SealWithSigner(ctx, rep, opt.Signer); serr != nil {
			sealErr = serr
			rep.VPMPSignature = ""
			if strings.TrimSpace(rep.CertificateID) == "" {
				rep.CertificateID = "unavailable"
			}
			rep.Notes = append(rep.Notes, "Attestation sealing warning: "+serr.Error())
		}
	} else {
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
