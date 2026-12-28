package coordinator

import (
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

// master_partial.go - partial reports: what a worker had measured when a
// run failed or was stopped, rebuilt from its last snapshot so a failed run
// still carries honest evidence.

func (m *Master) partialReportLocked(addr string) *report.Report {
	reason := m.failureReasons[addr]
	lastSeen := m.lastSeen[addr]
	end := lastSeen
	if end.IsZero() {
		end = m.runEndedAt
	}
	if end.IsZero() {
		end = time.Now()
	}
	start := m.runStartedAt

	if snap, ok := m.agg.SnapshotOf(addr); ok && snap != nil {
		return partialReportFromSnapshot(m.cfg.Scenario, snap, start, end, reason)
	}
	if reason == "" {
		return nil
	}
	return noSnapshotFailureReport(m.cfg.Scenario, start, end, reason)
}

func noSnapshotFailureReport(sc *config.Scenario, runStart, end time.Time, reason string) *report.Report {
	errs := map[string]uint64{
		"distributed:partial_worker": 1,
		"distributed:no_snapshot":    1,
	}

	rep := &report.Report{
		Status:        make(map[int]uint64),
		Errors:        errs,
		StartedAt:     time.Time{},
		EndedAt:       time.Time{},
		Duration:      0,
		TotalRequests: 0,
		TotalErrors:   0,
		RPS:           0,
		Overall: report.StepReport{
			Name:       "overall",
			Requests:   0,
			Errors:     0,
			Status:     make(map[int]uint64),
			ErrorTypes: copyErrorMap(errs),
		},
	}
	if sc != nil {
		rep.Name = sc.Name
		if sc.BaseURL != "" {
			rep.BaseURL = sc.BaseURL
		} else if len(sc.Steps) > 0 {
			rep.BaseURL = sc.Steps[0].URL
		}
		rep.LoadProfile = sc.Profile.Type
		rep.TargetRPS = sc.Profile.TargetRPS
	}
	// Preserve observation bounds only when defensible and consistent; do not
	// derive a measured duration from them.
	if !runStart.IsZero() && !end.IsZero() && !end.Before(runStart) {
		rep.StartedAt = runStart
		rep.EndedAt = end
	}
	_ = reason
	return rep
}

func partialReportFromSnapshot(sc *config.Scenario, snap *distproto.TelemetrySnapshot, runStart, end time.Time, reason string) *report.Report {
	if snap == nil {
		return nil
	}
	duration := time.Duration(snap.ElapsedMs) * time.Millisecond
	if duration < 0 {
		duration = 0
	}
	if end.IsZero() {
		if snap.Timestamp > 0 {
			end = time.UnixMilli(snap.Timestamp)
		} else {
			end = time.Now()
		}
	}
	start := time.Time{}
	if duration > 0 {
		start = end.Add(-duration)
	} else if !runStart.IsZero() && !end.Before(runStart) {
		// No defensible measured elapsed; do not fabricate duration from bounds.
		start = runStart
	}

	status := StatusFromProto(snap.StatusCodes)
	if status == nil {
		status = make(map[int]uint64)
	}
	errs := ErrorsFromProto(snap.ErrorTypes)
	if errs == nil {
		errs = make(map[string]uint64)
	}
	errs["distributed:partial_worker"]++
	if reason != "" {
		// Keep a bounded marker without inventing metric counts; counts remain snapshot-derived.
		_ = reason
	}

	rep := &report.Report{
		Status:        status,
		Errors:        errs,
		StartedAt:     start,
		EndedAt:       end,
		Duration:      duration,
		ActiveUsers:   snap.ActiveUsers,
		TotalRequests: uint64(snap.TotalRequests), // #nosec G115 -- counters are expected to remain within int64 range
		TotalErrors:   uint64(snap.TotalErrors),   // #nosec G115 -- counters are expected to remain within int64 range
		RPS:           snap.Rps,
	}
	if sc != nil {
		rep.Name = sc.Name
		if sc.BaseURL != "" {
			rep.BaseURL = sc.BaseURL
		} else if len(sc.Steps) > 0 {
			rep.BaseURL = sc.Steps[0].URL
		}
		rep.LoadProfile = sc.Profile.Type
		rep.TargetRPS = sc.Profile.TargetRPS
	}
	if rep.TotalRequests > 0 {
		rep.ErrorRatePct = float64(rep.TotalErrors) / float64(rep.TotalRequests) * 100
	}
	if rep.Duration > 0 && rep.RPS <= 0 {
		rep.RPS = float64(rep.TotalRequests) / rep.Duration.Seconds()
	}

	if lat := snap.Latency; lat != nil {
		min, avg, max, p50, p95, p99 := latencyFromProto(lat)
		rep.Overall = report.StepReport{
			Name:       "overall",
			Requests:   rep.TotalRequests,
			Errors:     rep.TotalErrors,
			Status:     copyStatusMap(status),
			ErrorTypes: copyErrorMap(errs),
			Min:        min,
			Avg:        avg,
			Max:        max,
			P50:        p50,
			P95:        p95,
			P99:        p99,
		}
	} else {
		rep.Overall = report.StepReport{
			Name:       "overall",
			Requests:   rep.TotalRequests,
			Errors:     rep.TotalErrors,
			Status:     copyStatusMap(status),
			ErrorTypes: copyErrorMap(errs),
		}
	}

	for _, st := range snap.Steps {
		if st == nil {
			continue
		}
		min, avg, max, p50, p95, p99 := latencyFromProto(st.Latency)
		sr := report.StepReport{
			Name:       st.Name,
			Requests:   uint64(st.Requests), // #nosec G115 -- counters are expected to remain within int64 range
			Errors:     uint64(st.Errors),   // #nosec G115 -- counters are expected to remain within int64 range
			Status:     StatusFromProto(st.StatusCodes),
			ErrorTypes: ErrorsFromProto(st.ErrorTypes),
			Min:        min,
			Avg:        avg,
			Max:        max,
			P50:        p50,
			P95:        p95,
			P99:        p99,
		}
		if sr.Status == nil {
			sr.Status = make(map[int]uint64)
		}
		if sr.ErrorTypes == nil {
			sr.ErrorTypes = make(map[string]uint64)
		}
		rep.Steps = append(rep.Steps, sr)
	}

	// Normalize timing for consistency without inventing planned duration.
	switch {
	case rep.Duration > 0 && !rep.StartedAt.IsZero():
		rep.EndedAt = rep.StartedAt.Add(rep.Duration)
	case rep.Duration > 0 && !rep.EndedAt.IsZero():
		rep.StartedAt = rep.EndedAt.Add(-rep.Duration)
	case rep.Duration <= 0:
		// No defensible measured duration; keep bounds only if both known, else leave unset.
		if rep.StartedAt.IsZero() || rep.EndedAt.IsZero() || rep.EndedAt.Before(rep.StartedAt) {
			rep.StartedAt = time.Time{}
			rep.EndedAt = time.Time{}
			rep.Duration = 0
		} else {
			rep.Duration = 0
		}
	}
	return rep
}

func copyStatusMap(in map[int]uint64) map[int]uint64 {
	out := make(map[int]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyErrorMap(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
