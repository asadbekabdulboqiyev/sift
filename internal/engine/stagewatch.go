package engine

import (
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
)

// StageMeasurement is one completed staircase stage, as observed by the
// engine's per-second timeline. Requests and Errors are the stage's own
// deltas (not cumulative), and P99MS is the worst per-second p99 inside the
// stage, so a short spike is never averaged away.
type StageMeasurement struct {
	Stage        int
	Users        int
	Requests     uint64
	Errors       uint64
	P99MS        float64
	ErrorRatePct float64
}

// measureStage computes the measurement for the stage covering
// [startSec, endSec] from cumulative timeline samples. It mirrors
// report.analyzeStages so the early-stop decision sees the same numbers the
// finished report will show. The boolean is false when the stage was not held
// to completion (no sample at endSec yet).
func measureStage(samples []metrics.TimelineSample, startSec, endSec, stage, users int) (StageMeasurement, bool) {
	at := func(sec int) int {
		idx := -1
		for i, s := range samples {
			if s.Second <= sec {
				// The synthetic final sample is not a held second.
				if !s.Partial {
					idx = i
				}
			} else {
				break
			}
		}
		return idx
	}
	afterIdx := at(endSec)
	if afterIdx < 0 || samples[afterIdx].Second < endSec {
		return StageMeasurement{Stage: stage, Users: users}, false
	}
	after := samples[afterIdx]
	var baseReq, baseErr uint64
	if stage > 1 {
		if b := at(startSec); b >= 0 {
			baseReq, baseErr = samples[b].Requests, samples[b].Errors
		}
	}
	m := StageMeasurement{
		Stage: stage, Users: users,
		Requests: after.Requests - baseReq,
		Errors:   after.Errors - baseErr,
	}
	if m.Requests > 0 {
		m.ErrorRatePct = float64(m.Errors) / float64(m.Requests) * 100
	}
	for _, s := range samples {
		if s.Second <= startSec || s.Second > endSec || s.Partial {
			continue
		}
		if s.P99MS > m.P99MS {
			m.P99MS = s.P99MS
		}
	}
	return m, true
}

// staircaseProfile is the minimal interface the stage-boundary watcher needs.
// *stepProfile and *dynamicStepProfile both implement it.
type staircaseProfile interface {
	stepSnapshot() (steps []int, stepDur time.Duration)
}

// stageBoundaryStop walks every staircase boundary the elapsed time has
// passed, measures the stage that just completed and stops when the observer
// vetoes it. checked is the number of stages already decided; it only advances
// for stages that were actually held to completion, so a late timeline sample
// is retried on the next tick instead of being skipped.
func stageBoundaryStop(step staircaseProfile, observer func(StageMeasurement) bool, samples []metrics.TimelineSample, checked *int) bool {
	steps, stepDur := step.stepSnapshot()
	stepSec := int(stepDur / time.Second)
	if stepSec <= 0 {
		return false
	}
	// The timeline sample at a stage's last second is the proof that the
	// stage was held to completion, and it is the only clock that matters:
	// gating on the wall clock as well made the decision wait for the next
	// tick after the sample landed, so a crashing stage could run a whole
	// extra second before the stop. Read the samples instead of the clock.
	for *checked < len(steps) {
		m, complete := measureStage(samples, *checked*stepSec, (*checked+1)*stepSec, *checked+1, steps[*checked])
		if !complete {
			break
		}
		*checked++
		if m.Requests > 0 && !observer(m) {
			return true
		}
	}
	return false
}
