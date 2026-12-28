// Package coordinator implements the distributed master/worker control plane:
// scenario distribution, live telemetry streaming, result aggregation and the
// gRPC service surface shared by `Sift-master` and
// `Sift-worker`.
package coordinator

import (
	"math"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// StatusToProto converts an in-process status-code histogram into proto form.
func StatusToProto(m map[int]uint64) map[int32]int64 {
	out := make(map[int32]int64, len(m))
	for k, v := range m {
		out[int32(k)] = int64(v) // #nosec G115 -- configuration/protocol values are within expected int32 range
	}
	return out
}

// StatusFromProto converts a proto status-code histogram into in-process form.
func StatusFromProto(m map[int32]int64) map[int]uint64 {
	out := make(map[int]uint64, len(m))
	for k, v := range m {
		out[int(k)] = uint64(v) // #nosec G115 -- values are non-negative and within domain bounds
	}
	return out
}

// ErrorsToProto converts an in-process error histogram into proto form.
func ErrorsToProto(m map[string]uint64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = int64(v) // #nosec G115 -- value is within expected domain bounds
	}
	return out
}

// ErrorsFromProto converts a proto error histogram into in-process form.
func ErrorsFromProto(m map[string]int64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = uint64(v) // #nosec G115 -- values are non-negative and within domain bounds
	}
	return out
}

// latencyField converts one proto latency value, preferring nanoseconds.
// The *_ms fields truncate sub-millisecond latencies to zero, so a loopback p50
// (tens of microseconds) used to arrive as 0; *_ns is filled by this build and
// absent (zero) from older peers, which fall back to the ms value.
func latencyField(ns, ms int64) time.Duration {
	if ns > 0 {
		return time.Duration(ns)
	}
	return time.Duration(ms) * time.Millisecond
}

// LatencyToProto converts a histogram snapshot into proto percentiles. Both
// the legacy millisecond fields and the nanosecond mirrors are filled.
func LatencyToProto(snap metrics.HistogramSnapshot) *distproto.LatencyPercentiles {
	p50, p95, p99 := snap.Percentile(0.50), snap.Percentile(0.95), snap.Percentile(0.99)
	return &distproto.LatencyPercentiles{
		P50Ms: p50.Milliseconds(),
		P95Ms: p95.Milliseconds(),
		P99Ms: p99.Milliseconds(),
		AvgMs: snap.Average.Milliseconds(),
		MinMs: snap.Min.Milliseconds(),
		MaxMs: snap.Max.Milliseconds(),
		P50Ns: int64(p50),
		P95Ns: int64(p95),
		P99Ns: int64(p99),
		AvgNs: int64(snap.Average),
		MinNs: int64(snap.Min),
		MaxNs: int64(snap.Max),
	}
}

func latencyFromProto(p *distproto.LatencyPercentiles) (min, avg, max, p50, p95, p99 time.Duration) {
	if p == nil {
		return
	}
	return latencyField(p.MinNs, p.MinMs),
		latencyField(p.AvgNs, p.AvgMs),
		latencyField(p.MaxNs, p.MaxMs),
		latencyField(p.P50Ns, p.P50Ms),
		latencyField(p.P95Ns, p.P95Ms),
		latencyField(p.P99Ns, p.P99Ms)
}

// TelemetryToProto snapshots a live *metrics.Telemetry into a proto message,
// including per-step breakdowns. Safe to call while the run is in progress.
func TelemetryToProto(tel *metrics.Telemetry, snap metrics.HistogramSnapshot) *distproto.TelemetrySnapshot {
	ts := &distproto.TelemetrySnapshot{
		Timestamp:     time.Now().UnixMilli(),
		ElapsedMs:     tel.Elapsed().Milliseconds(),
		TotalRequests: int64(tel.TotalRequests()), // #nosec G115 -- counters are expected to remain within int64 range
		TotalErrors:   int64(tel.TotalErrors()),   // #nosec G115 -- counters are expected to remain within int64 range
		Rps:           tel.RPS(),
		ActiveUsers:   tel.ActiveUsers.Load(),
		StatusCodes:   StatusToProto(tel.StatusCodes()),
		ErrorTypes:    ErrorsToProto(tel.Errors()),
		Latency:       LatencyToProto(snap),
	}
	// Telemetry.AddStep appends under a lock; snapshot before iterating so
	// coordinator conversion cannot race an active run's step updates.
	for _, step := range tel.StepsSnapshot() {
		ts.Steps = append(ts.Steps, &distproto.StepTelemetry{
			Name:        step.Name,
			Requests:    int64(step.Requests()),   // #nosec G115 -- counters are expected to remain within int64 range
			Errors:      int64(step.ErrorCount()), // #nosec G115 -- counters are expected to remain within int64 range
			Latency:     LatencyToProto(step.Latency.Snapshot()),
			StatusCodes: StatusToProto(step.StatusCodes()),
			ErrorTypes:  ErrorsToProto(step.Errors()),
		})
	}
	return ts
}

// StepReportToProto converts an in-process step report into proto form.
func StepReportToProto(s *report.StepReport) *distproto.StepReport {
	if s == nil {
		return nil
	}
	return &distproto.StepReport{
		Name:        s.Name,
		Requests:    int64(s.Requests), // #nosec G115 -- counters are expected to remain within int64 range
		Errors:      int64(s.Errors),   // #nosec G115 -- counters are expected to remain within int64 range
		StatusCodes: StatusToProto(s.Status),
		ErrorTypes:  ErrorsToProto(s.ErrorTypes),
		MinMs:       s.Min.Milliseconds(),
		AvgMs:       s.Avg.Milliseconds(),
		MaxMs:       s.Max.Milliseconds(),
		P50Ms:       s.P50.Milliseconds(),
		P95Ms:       s.P95.Milliseconds(),
		P99Ms:       s.P99.Milliseconds(),
		MinNs:       int64(s.Min),
		AvgNs:       int64(s.Avg),
		MaxNs:       int64(s.Max),
		P50Ns:       int64(s.P50),
		P95Ns:       int64(s.P95),
		P99Ns:       int64(s.P99),
	}
}

// StepReportFromProto converts a proto step report into in-process form.
func StepReportFromProto(s *distproto.StepReport) report.StepReport {
	if s == nil {
		return report.StepReport{}
	}
	return report.StepReport{
		Name:       s.Name,
		Requests:   uint64(s.Requests), // #nosec G115 -- counters are expected to remain within int64 range
		Errors:     uint64(s.Errors),   // #nosec G115 -- counters are expected to remain within int64 range
		Status:     StatusFromProto(s.StatusCodes),
		ErrorTypes: ErrorsFromProto(s.ErrorTypes),
		Min:        latencyField(s.MinNs, s.MinMs),
		Avg:        latencyField(s.AvgNs, s.AvgMs),
		Max:        latencyField(s.MaxNs, s.MaxMs),
		P50:        latencyField(s.P50Ns, s.P50Ms),
		P95:        latencyField(s.P95Ns, s.P95Ms),
		P99:        latencyField(s.P99Ns, s.P99Ms),
	}
}

// ReportToProto converts a full report into proto form for transport.
func ReportToProto(r *report.Report) *distproto.Report {
	if r == nil {
		return nil
	}
	out := &distproto.Report{
		Name:          r.Name,
		BaseUrl:       r.BaseURL,
		LoadProfile:   r.LoadProfile,
		StartedAt:     r.StartedAt.UnixMilli(),
		EndedAt:       r.EndedAt.UnixMilli(),
		DurationMs:    r.Duration.Milliseconds(),
		ActiveUsers:   r.ActiveUsers,
		TotalRequests: int64(r.TotalRequests), // #nosec G115 -- counters are expected to remain within int64 range
		TotalErrors:   int64(r.TotalErrors),   // #nosec G115 -- counters are expected to remain within int64 range
		ErrorRatePct:  r.ErrorRatePct,
		Rps:           r.RPS,
		StatusCodes:   StatusToProto(r.Status),
		Errors:        ErrorsToProto(r.Errors),
		Overall:       StepReportToProto(&r.Overall),
		Sla:           slaResultsToProto(r.SLA),
	}
	for i := range r.Steps {
		out.Steps = append(out.Steps, StepReportToProto(&r.Steps[i]))
	}
	for _, s := range r.Timeline {
		out.Timeline = append(out.Timeline, &distproto.TimelineSample{
			Second:        int32(s.Second),   // #nosec G115 -- counters are expected to remain within int64 range
			RequestsTotal: int64(s.Requests), // #nosec G115 -- counters are expected to remain within int64 range
			ErrorsTotal:   int64(s.Errors),   // #nosec G115 -- counters are expected to remain within int64 range
			ActiveUsers:   s.ActiveUsers,
		})
	}
	return out
}

// ReportFromProto converts a transported proto report back into a report.Report.
// Duration is treated as the actual elapsed timing source of truth: when a
// start timestamp and duration are present, EndedAt is normalized for
// consistency (mirrors report.Build timing semantics). Proto timestamp fields
// use 0 to mean "unset" (Unix epoch is not treated as a real timestamp).
func ReportFromProto(r *distproto.Report) *report.Report {
	if r == nil {
		return nil
	}
	var startedAt, endedAt time.Time
	if r.StartedAt != 0 {
		startedAt = time.UnixMilli(r.StartedAt)
	}
	if r.EndedAt != 0 {
		endedAt = time.UnixMilli(r.EndedAt)
	}
	duration := time.Duration(r.DurationMs) * time.Millisecond
	if duration < 0 {
		duration = 0
	}
	switch {
	case !startedAt.IsZero() && duration > 0:
		endedAt = startedAt.Add(duration)
	case !startedAt.IsZero() && endedAt.Before(startedAt):
		endedAt = startedAt
	case startedAt.IsZero() && !endedAt.IsZero() && duration > 0:
		// Infer start for consistency when only end+duration are known.
		startedAt = endedAt.Add(-duration)
	}
	out := &report.Report{
		Name:          r.Name,
		BaseURL:       r.BaseUrl,
		LoadProfile:   r.LoadProfile,
		StartedAt:     startedAt,
		EndedAt:       endedAt,
		Duration:      duration,
		ActiveUsers:   r.ActiveUsers,
		TotalRequests: uint64(r.TotalRequests), // #nosec G115 -- counters are expected to remain within int64 range
		TotalErrors:   uint64(r.TotalErrors),   // #nosec G115 -- counters are expected to remain within int64 range
		ErrorRatePct:  r.ErrorRatePct,
		RPS:           r.Rps,
		Status:        StatusFromProto(r.StatusCodes),
		Errors:        ErrorsFromProto(r.Errors),
		Overall:       StepReportFromProto(r.Overall),
		SLA:           slaResultsFromProto(r.Sla),
	}
	for _, s := range r.Steps {
		out.Steps = append(out.Steps, StepReportFromProto(s))
	}
	for _, s := range r.Timeline {
		out.Timeline = append(out.Timeline, metrics.TimelineSample{
			Second:      int(s.Second),
			Requests:    uint64(s.RequestsTotal), // #nosec G115 -- counters are expected to remain within int64 range
			Errors:      uint64(s.ErrorsTotal),   // #nosec G115 -- counters are expected to remain within int64 range
			ActiveUsers: s.ActiveUsers,
		})
	}
	return out
}

func slaResultsToProto(results []report.SLAResult) []*distproto.SLAResult {
	out := make([]*distproto.SLAResult, len(results))
	for i, r := range results {
		out[i] = &distproto.SLAResult{
			Metric: r.Metric,
			Target: r.Target,
			Actual: r.Actual,
			Pass:   r.Pass,
		}
	}
	return out
}

func slaResultsFromProto(results []*distproto.SLAResult) []report.SLAResult {
	out := make([]report.SLAResult, len(results))
	for i, r := range results {
		out[i] = report.SLAResult{
			Metric: r.Metric,
			Target: r.Target,
			Actual: r.Actual,
			Pass:   r.Pass,
		}
	}
	return out
}

// ScenarioToProto converts a scenario into its wire representation.
func ScenarioToProto(sc *config.Scenario) *distproto.Scenario {
	if sc == nil {
		return nil
	}
	out := &distproto.Scenario{
		Name:      sc.Name,
		BaseUrl:   sc.BaseURL,
		Variables: sc.Variables,
		Profile: &distproto.LoadProfile{
			Type:           sc.Profile.Type,
			Users:          int32(sc.Profile.Users),       // #nosec G115 -- configuration/protocol values are within expected int32 range
			Duration:       int32(sc.Profile.Duration),    // #nosec G115 -- configuration/protocol values are within expected int32 range
			RampUp:         int32(sc.Profile.RampUp),      // #nosec G115 -- configuration/protocol values are within expected int32 range
			SpikeUsers:     int32(sc.Profile.SpikeUsers),  // #nosec G115 -- configuration/protocol values are within expected int32 range
			SpikeWarmup:    int32(sc.Profile.SpikeWarmup), // #nosec G115 -- configuration/protocol values are within expected int32 range
			SpikeHold:      int32(sc.Profile.SpikeHold),   // #nosec G115 -- configuration/protocol values are within expected int32 range
			WavePeriod:     int32(sc.Profile.WavePeriod),  // #nosec G115 -- configuration/protocol values are within expected int32 range
			Rps:            int32(sc.Profile.RPS),         // #nosec G115 -- configuration/protocol values are within expected int32 range
			TargetRps:      int32(sc.Profile.TargetRPS),   // #nosec G115 -- configuration/protocol values are within expected int32 range
			Timeout:        int32(sc.Profile.Timeout),     // #nosec G115 -- configuration/protocol values are within expected int32 range
			KeepAlive:      sc.Profile.KeepAlive != nil && *sc.Profile.KeepAlive,
			TlsFingerprint: sc.Profile.TLSFingerprint,
		},
		Sla: scenarioSLAToProto(sc.SLA),
	}
	for _, s := range sc.Steps {
		out.Steps = append(out.Steps, stepToProto(s))
	}
	return out
}

// stepToProto converts one step (recursively, for type:if branches).
// Every serialized config.Step field must be mapped here — the
// completeness ratchet in convert_completeness_test.go fails CI when a
// new config field is added without a wire counterpart. Parsed-at-
// Normalize fields (Cond, StopStatusLower/Upper) are intentionally not
// carried: the worker re-derives them in Normalize.
func stepToProto(s config.Step) *distproto.Step {
	step := &distproto.Step{
		Name:               s.Name,
		Type:               s.Type,
		Method:             s.Method,
		Url:                s.URL,
		Headers:            s.Headers,
		Body:               s.Body,
		Timeout:            int32(s.Timeout), // #nosec G115 -- configuration/protocol values are within expected int32 range
		FrameType:          s.FrameType,
		GrpcMethod:         s.GrpcMethod,
		GrpcStream:         s.GrpcStream,
		AwaitResponse:      s.AwaitResponse,
		Session:            s.Session,
		RaceConcurrency:    int32(s.RaceConcurrency), // #nosec G115 -- configuration/protocol values are within expected int32 range
		RaceIdempotencyKey: s.RaceIdempotencyKey,
		ThinkTime:          s.ThinkTime,
		SkipOnError:        s.SkipOnError,
		OnError:            s.OnError,
		Retries:            int32(s.Retries), // #nosec G115 -- configuration/protocol values are within expected int32 range
		RetryBackoff:       s.RetryBackoff,
		StopOnStatus:       s.StopOnStatus,
		Condition:          s.Condition,
	}
	for _, ext := range s.Extract {
		step.Extract = append(step.Extract, &distproto.Extract{
			Name: ext.Name,
			From: ext.From,
			Path: ext.Path,
		})
	}
	for _, ass := range s.Assertions {
		step.Assertions = append(step.Assertions, &distproto.Assertion{
			Type:  ass.Type,
			Value: ass.Value,
		})
	}
	for _, nested := range s.Steps {
		step.Steps = append(step.Steps, stepToProto(nested))
	}
	return step
}

// ScenarioFromProto rebuilds a scenario from the wire representation. It
// returns ok=false for a nil/empty payload.
func ScenarioFromProto(p *distproto.Scenario) (*config.Scenario, bool) {
	if p == nil {
		return nil, false
	}
	sc := &config.Scenario{
		Name:      p.Name,
		BaseURL:   p.BaseUrl,
		Variables: p.Variables,
	}
	if p.Profile != nil {
		keepAlive := p.Profile.KeepAlive
		sc.Profile = config.Profile{
			Type:           p.Profile.Type,
			Users:          int(p.Profile.Users),
			Duration:       int(p.Profile.Duration),
			RampUp:         int(p.Profile.RampUp),
			SpikeUsers:     int(p.Profile.SpikeUsers),
			SpikeWarmup:    int(p.Profile.SpikeWarmup),
			SpikeHold:      int(p.Profile.SpikeHold),
			WavePeriod:     int(p.Profile.WavePeriod),
			RPS:            int(p.Profile.Rps),
			TargetRPS:      int(p.Profile.TargetRps),
			Timeout:        int(p.Profile.Timeout),
			KeepAlive:      &keepAlive,
			TLSFingerprint: p.Profile.TlsFingerprint,
		}
	}
	for _, s := range p.Steps {
		sc.Steps = append(sc.Steps, stepFromProto(s))
	}
	if p.Sla != nil {
		sc.SLA = &config.SLA{
			MaxP99Ms:        p.Sla.MaxP99Ms,
			MaxAvgMs:        p.Sla.MaxAvgMs,
			MaxErrorRatePct: p.Sla.MaxErrorRatePct,
			MinRPS:          p.Sla.MinRps,
		}
	}
	return sc, true
}

// stepFromProto rebuilds one step (recursively, for type:if branches).
// Mirror of stepToProto: every serialized config.Step field maps here.
func stepFromProto(s *distproto.Step) config.Step {
	if s == nil {
		return config.Step{}
	}
	step := config.Step{
		Name:               s.Name,
		Type:               s.Type,
		Method:             s.Method,
		URL:                s.Url,
		Headers:            s.Headers,
		Body:               s.Body,
		Timeout:            int(s.Timeout),
		FrameType:          s.FrameType,
		GrpcMethod:         s.GrpcMethod,
		GrpcStream:         s.GrpcStream,
		AwaitResponse:      s.AwaitResponse,
		Session:            s.Session,
		RaceConcurrency:    int(s.RaceConcurrency),
		RaceIdempotencyKey: s.RaceIdempotencyKey,
		ThinkTime:          s.ThinkTime,
		SkipOnError:        s.SkipOnError,
		OnError:            s.OnError,
		Retries:            int(s.Retries),
		RetryBackoff:       s.RetryBackoff,
		StopOnStatus:       s.StopOnStatus,
		Condition:          s.Condition,
	}
	for _, ext := range s.Extract {
		step.Extract = append(step.Extract, config.Extract{
			Name: ext.Name,
			From: ext.From,
			Path: ext.Path,
		})
	}
	for _, ass := range s.Assertions {
		step.Assertions = append(step.Assertions, config.Assertion{
			Type:  ass.Type,
			Value: ass.Value,
		})
	}
	for _, nested := range s.Steps {
		step.Steps = append(step.Steps, stepFromProto(nested))
	}
	return step
}

// invalidSLAThreshold is the finite, always-failing value used when a
// configured threshold is NaN or Inf. config.SLA.Normalize rejects those at
// load time; this is the second layer. The proto has no error field, so the
// rejection is reflected in the returned value: a negative threshold that
// report.EvaluateSLA always emits as a failing check. Returning nil here would
// silently drop the gate, and forwarding NaN could let a `> 0` gate pass.
const invalidSLAThreshold = -1.0

func scenarioSLAToProto(sla *config.SLA) *distproto.SLA {
	// Only an exact zero disables a check. `<= 0` also swallowed negative
	// budgets, and NaN/Inf are unorderable, so compare against zero explicitly.
	if sla == nil || (sla.MaxP99Ms == 0 && sla.MaxAvgMs == 0 && sla.MaxErrorRatePct == 0 && sla.MinRPS == 0) {
		return nil
	}
	return &distproto.SLA{
		MaxP99Ms:        finiteSLAThreshold(sla.MaxP99Ms),
		MaxAvgMs:        finiteSLAThreshold(sla.MaxAvgMs),
		MaxErrorRatePct: finiteSLAThreshold(sla.MaxErrorRatePct),
		MinRps:          finiteSLAThreshold(sla.MinRPS),
	}
}

// finiteSLAThreshold maps non-finite thresholds onto a sentinel that can never
// satisfy a gate, keeping them off the wire without disabling the check.
func finiteSLAThreshold(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return invalidSLAThreshold
	}
	return v
}
