package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/dashboard"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/evidence"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
	"github.com/asadbekabdulboqiyev/sift/internal/xray"
)

// dashboardAuthOptions translates the CLI auth flags into the dashboard's
// auth options without changing any default or validation.
func dashboardAuthOptions(o *runOptions) dashboard.AuthOptions {
	// Mirror the standalone sift-dashboard flags: --dashboard-auth-oidc takes
	// issuer:client_id pairs (the last valid pair wins) and --dashboard-auth-rbac
	// takes subject:role1,role2 assignments. Split on the LAST colon so an
	// issuer that is a URL ("https://issuer.example.com:client-id") works too.
	// The role claim defaults to "role", matching sift-dashboard's hardcoded
	// value; it stays empty when OIDC is not configured so existing defaults
	// are untouched.
	var oidcIssuer, oidcClientID, roleClaim string
	for _, entry := range o.dashAuthOIDC {
		idx := strings.LastIndex(entry, ":")
		if idx <= 0 || idx == len(entry)-1 {
			continue
		}
		oidcIssuer = strings.TrimSpace(entry[:idx])
		oidcClientID = strings.TrimSpace(entry[idx+1:])
	}
	if oidcIssuer != "" && oidcClientID != "" {
		roleClaim = "role"
	}

	return dashboard.AuthOptions{
		Tokens:         o.dashAuthTokens,
		APIKeyHashes:   o.dashAuthAPIKeys,
		AllowedOrigins: o.dashAuthOrigins,
		RateLimitRPS:   o.dashAuthRateLimit,
		RateLimitBurst: o.dashAuthBurst,
		TrustProxy:     o.dashAuthProxy,
		AllowAnonymous: o.dashAuthInsecure,
		OIDCIssuer:     oidcIssuer,
		OIDCClientID:   oidcClientID,
		OIDCRoleClaim:  roleClaim,
		OIDCRoleMap:    dashboard.ParseOIDCRoleMap(o.dashAuthOIDCRoleMap),
		RBACEnabled:    o.dashAuthRBACEnabled,
		RBACRole:       o.dashAuthRBAC,
	}
}

func applyRunPreWarm(o *runOptions) {
	if o.preWarm {
		o.scenario.PreWarm = true
		if o.preWarmConns > 0 {
			o.scenario.PreWarmConnections = o.preWarmConns
		}
	}
}

func printRunWarnings(o *runOptions) {
	fmt.Fprintln(os.Stderr, "WARNING: Sift is a load testing tool. Only run it against systems you own or")
	fmt.Fprintln(os.Stderr, "have explicit written permission to test. Unauthorized load floods are illegal (DDoS).")
	if o.scenario.Profile.TLSFingerprint != "" {
		fmt.Fprintf(os.Stderr, "TLS fingerprint: masking ClientHello as %q (JA3-mitigation bypass)\n", o.scenario.Profile.TLSFingerprint)
	}
	if summary := transportSummary(runTransportConfig(o)); summary != "transport: none" {
		fmt.Fprintln(os.Stderr, summary)
	}
}

// applyRunTransportOptions maps --no-http2 onto the profile (nil = enabled,
// true by default). The transport wiring itself lives in internal/engine/client.go.
func applyRunTransportOptions(o *runOptions) {
	if o.noHTTP2 {
		off := false
		o.scenario.Profile.Http2 = &off
	}
}

// executeRun drives the engine and assembles the report. It does not write or
// print anything: gating and persistence are renderRunReport's job, so a run
// that trips a gate still leaves its evidence behind.
func executeRun(ctx context.Context, o *runOptions, eng *engine.Engine) (*report.Report, *evidence.Collector) {
	fmt.Fprintf(os.Stderr, "Sift v%s | target: %s | profile: %s | duration: %ds\n",
		buildVersion, targetDisplay(o.scenario), o.scenario.Profile.Type, o.scenario.Profile.TotalDuration())

	var progress *engine.ProgressTracker
	if !o.quiet {
		dur := time.Duration(o.scenario.Profile.TotalDuration()) * time.Second
		progress = engine.NewProgressTracker(dur, o.scenario.Profile.Users)
	}

	// Sift: when a bundle is requested, every measured request is fed to a
	// collector as well, so the evidence pack is built from the same
	// measurements the report is — not from a summary of them.
	var collector *evidence.Collector
	var err error
	runOpts := engine.RunOptions{Out: os.Stderr, Quiet: o.quiet, Progress: progress}
	// Sampled response DLP: one in every hundred responses is inspected for
	// cardholder/PII data. Off on raw benchmarks unless --test-dlp, on for
	// banking dashboard runs; a leak becomes a failing SLA entry below.
	var dlp *bankdlp.Watch
	if dlpRequested(o) {
		dlp = &bankdlp.Watch{}
		runOpts.ResponseDLP = dlp.Inspect
	}
	if o.scenario.Profile.StopOnCrash {
		runOpts.StageObserver = func(m engine.StageMeasurement) bool {
			crash := m.ErrorRatePct > report.CrashErrorPct || m.P99MS > report.CrashP99MS
			verdict := "safe"
			if crash {
				verdict = "CRASH"
			} else if m.P99MS > report.SafeP99MS || m.ErrorRatePct > report.SafeErrorPct {
				verdict = "warning"
			}
			fmt.Fprintf(os.Stderr, "stage %d: %d users, p99 %.0f ms, errors %.1f%% -> %s\n",
				m.Stage, m.Users, m.P99MS, m.ErrorRatePct, verdict)
			return !crash
		}
	}
	if strings.TrimSpace(o.emitBundle) != "" {
		worker := strings.TrimSpace(o.bundleWorker)
		if worker == "" {
			worker = defaultWorkerID()
		}
		collector, err = evidence.NewCollector(worker)
		if err != nil {
			fatal(err)
		}
		runOpts.Samples = collector
	}
	if c := guard.CurrentCircuit(); c != nil {
		// Every executed request attempt feeds the breaker before the
		// optional evidence collector sees it.
		runOpts.Samples = circuitSink{next: runOpts.Samples, c: c}
	}

	// Deep X-Ray: sample the kernel counters once per second for exactly as
	// long as the run lasts. On a platform without /proc the sampler stops on
	// its first error and the verdict says so - the run itself is unaffected.
	var (
		xrayDeltas  []xray.ProcDelta
		probeEvents []xray.ProbeEvent
		probeStatus xray.ProbeStatus
		telemetry   *metrics.Telemetry
	)
	if o.xrayDeep {
		// The kernel sensor runs alongside the /proc sampler: on a build with
		// eBPF support and the privileges it yields attributed events, and
		// otherwise it is the explicit fallback that just waits.
		probe := xray.NewProbeCollector(xray.ProbeOptions{OptIn: true, ObjectPath: o.ebpfObject})
		probeStatus = probe.Status()
		probeCtx, probeCancel := context.WithCancel(ctx)
		var (
			probeMu   sync.Mutex
			collected []xray.ProbeEvent
		)
		probeDone := make(chan struct{})
		go func() {
			defer close(probeDone)
			_ = probe.Run(probeCtx, func(ev xray.ProbeEvent) {
				probeMu.Lock()
				if len(collected) < 10000 {
					collected = append(collected, ev)
				}
				probeMu.Unlock()
			})
		}()
		stop := make(chan struct{})
		done := make(chan []xray.ProcDelta, 1)
		go func() {
			collector := xray.NewProcCollector()
			var deltas []xray.ProcDelta
			first := true
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					done <- deltas
					return
				case <-ticker.C:
					d, _, err := collector.Sample()
					if err != nil {
						done <- deltas
						return
					}
					if first { // the first sample has no previous to subtract
						first = false
						continue
					}
					deltas = append(deltas, d)
				}
			}
		}()
		telemetry, err = eng.Run(ctx, runOpts)
		close(stop)
		xrayDeltas = <-done
		// Stop the sensor and take its events before the verdict is built.
		probeCancel()
		<-probeDone
		_ = probe.Close()
		probeMu.Lock()
		probeEvents = append(probeEvents, collected...)
		probeMu.Unlock()
	} else {
		telemetry, err = eng.Run(ctx, runOpts)
	}
	if err != nil {
		fatal(err)
	}
	if progress != nil {
		progress.Finish()
	}

	r := report.Build(telemetry, o.scenario)
	if inf := eng.CapacityInflection(); inf != nil {
		if r.BreakingPoint == nil {
			r.BreakingPoint = report.Forecast(r)
		}
		r.BreakingPoint.Inflection = inf
		if inf.Converged && inf.BrokenUsers > 0 {
			r.BreakingPoint.Verdict = fmt.Sprintf("AIMD+binary search converged: breaks at ~%d users (p99 %.0f ms, errors %.2f%%), safe up to %d users (±%.0f%%).", inf.InflectionUsers, inf.InflectionP99MS, inf.InflectionErrorPct, inf.SafeUsers, inf.AccuracyTarget*100)
		} else if inf.Converged {
			r.BreakingPoint.Verdict = fmt.Sprintf("AIMD+binary search: no break observed up to %d users (±%.0f%% target).", inf.SafeUsers, inf.AccuracyTarget*100)
		}
	}
	if o.xrayDeep {
		verdict := deepVerdict(r.Timeline, xrayDeltas, probeEvents, probeStatus, r.RPS)
		r.XRayDeep = &verdict
	}
	if dlp != nil {
		dlpSLA(&r, dlp)
		dlpCleanNote(dlp)
	}
	if strings.TrimSpace(o.resourceEvidenceFile) != "" {
		b, readErr := os.ReadFile(o.resourceEvidenceFile)
		if readErr != nil {
			fatal(fmt.Errorf("resource evidence: read %s: %w", o.resourceEvidenceFile, readErr))
		}
		if !json.Valid(b) {
			fatal(fmt.Errorf("resource evidence: %s is not valid JSON", o.resourceEvidenceFile))
		}
		r.ResourceEvidence = json.RawMessage(b)
	}
	return &r, collector
}

// deepVerdict pairs the per-second run timeline with the kernel deltas the
// sampler collected and asks internal/xray for the deterministic verdict.
func deepVerdict(timeline []metrics.TimelineSample, deltas []xray.ProcDelta, events []xray.ProbeEvent, sensor xray.ProbeStatus, rps float64) xray.DeepVerdict {
	latency := make([]float64, 0, len(timeline))
	var peakP99 float64
	for _, sample := range timeline {
		latency = append(latency, sample.P99MS)
		if sample.P99MS > peakP99 {
			peakP99 = sample.P99MS
		}
	}
	return xray.AnalyzeDeep(xray.DeepInput{Latency: latency, Deltas: deltas, ProbeEvents: events, Sensor: sensor}, peakP99, rps)
}

// circuitSink feeds every engine sample into the target circuit breaker and
// forwards it to the wrapped sink (the evidence collector, when emitting).
type circuitSink struct {
	next engine.SampleSink
	c    *guard.Circuit
}

func (s circuitSink) Emit(sample engine.Sample) {
	s.c.Record(time.Now(), sample.Status, time.Duration(sample.LatencyNS))
	if s.next != nil {
		s.next.Emit(sample)
	}
}
