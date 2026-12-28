package audit360

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// orchestrator_load.go - the load-limit stage: the measured staircase, the
// client-limited detection (a rejected load measures the client, not the
// site) and the reachability probes it uses.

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

	// `sift audit` is a banking scenario: sampled response DLP runs with the
	// load stage. It inspects one in every hundred responses (bounded 8KB) and
	// keeps masked evidence only, so the measured ramp is not disturbed.
	dlpWatch := &bankdlp.Watch{}

	type runRes struct{ err error }
	done := make(chan runRes, 1)
	go func() {
		_, err := eng.Run(runCtx, engine.RunOptions{Quiet: true, ResponseDLP: dlpWatch.Inspect})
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
		if dlpWatch.HasLeaks() {
			out.Notes = append(out.Notes, "DLP: cardholder/PII data detected in sampled load responses ("+dlpWatch.Summary()+"). Evidence is redacted; raw values were never stored.")
		}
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
