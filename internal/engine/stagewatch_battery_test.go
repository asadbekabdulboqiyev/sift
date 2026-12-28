package engine

import (
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
)

// lcg is a tiny deterministic generator so the battery explores many shapes
// without depending on the math/rand stream.
type lcg uint64

func (l *lcg) next() uint64 {
	*l = *l*6364136223846793005 + 1442695040888963407
	return uint64(*l)
}

func (l *lcg) intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(l.next() % uint64(n))
}

// genSamples builds a strictly increasing per-second timeline: cumulative
// requests and errors only grow, and per-second p99 jumps around so the
// worst-of-window rule is exercised.
func genSamples(g *lcg, seconds int) []metrics.TimelineSample {
	out := make([]metrics.TimelineSample, 0, seconds)
	var req, errs uint64
	for i := 1; i <= seconds; i++ {
		req += uint64(1 + g.intn(50))
		errs += uint64(g.intn(4))
		out = append(out, metrics.TimelineSample{
			Second:   i,
			Requests: req,
			Errors:   errs,
			P99MS:    float64(g.intn(3000)),
		})
	}
	return out
}

func sampleAt(samples []metrics.TimelineSample, sec int) (metrics.TimelineSample, bool) {
	for _, s := range samples {
		if s.Second == sec {
			return s, true
		}
	}
	return metrics.TimelineSample{}, false
}

// TestMeasureStageBattery runs 100 generated stages and checks that the
// measurement is exactly the delta between the stage's boundaries, that the
// error rate follows from it, and that p99 is the worst second inside the
// window (not the last one, not the average).
func TestMeasureStageBattery(t *testing.T) {
	var g lcg = 7
	for i := 0; i < 100; i++ {
		t.Run("measure-stage", func(t *testing.T) {
			total := 4 + g.intn(40)
			samples := genSamples(&g, total)
			stage := 1 + g.intn(5)
			stepSec := 1 + g.intn(5)
			startSec := (stage - 1) * stepSec
			endSec := stage * stepSec
			if endSec > total {
				endSec = total
				startSec = endSec - stepSec
				if startSec < 0 {
					startSec = 0
				}
				stage = 1 + startSec/stepSec
			}
			users := 1 + g.intn(500)
			m, ok := measureStage(samples, startSec, endSec, stage, users)
			if !ok {
				t.Fatalf("stage %d [%d,%d] of %d samples reported incomplete", stage, startSec, endSec, len(samples))
			}
			if m.Stage != stage || m.Users != users {
				t.Fatalf("identity = (%d,%d), want (%d,%d)", m.Stage, m.Users, stage, users)
			}
			after, _ := sampleAt(samples, endSec)
			var baseReq, baseErr uint64
			if stage > 1 {
				base, _ := sampleAt(samples, startSec)
				baseReq, baseErr = base.Requests, base.Errors
			}
			if want := after.Requests - baseReq; m.Requests != want {
				t.Fatalf("requests = %d, want %d", m.Requests, want)
			}
			if want := after.Errors - baseErr; m.Errors != want {
				t.Fatalf("errors = %d, want %d", m.Errors, want)
			}
			if m.Requests > 0 {
				if want := float64(m.Errors) / float64(m.Requests) * 100; m.ErrorRatePct != want {
					t.Fatalf("error rate = %v, want %v", m.ErrorRatePct, want)
				}
			}
			var worst float64
			for _, s := range samples {
				if s.Second > startSec && s.Second <= endSec && s.P99MS > worst {
					worst = s.P99MS
				}
			}
			if m.P99MS != worst {
				t.Fatalf("p99 = %v, want worst-in-window %v", m.P99MS, worst)
			}
		})
	}
}

// TestMeasureStageIncomplete pins the retry contract: a stage with no sample
// at its end second is reported incomplete, with identity filled in.
func TestMeasureStageIncomplete(t *testing.T) {
	samples := []metrics.TimelineSample{{Second: 1, Requests: 10}, {Second: 2, Requests: 20}}
	m, ok := measureStage(samples, 2, 4, 2, 7)
	if ok {
		t.Fatalf("stage ending at 4 was reported complete")
	}
	if m.Stage != 2 || m.Users != 7 {
		t.Fatalf("identity = (%d,%d), want (2,7)", m.Stage, m.Users)
	}
	if m.Requests != 0 || m.Errors != 0 {
		t.Fatalf("incomplete stage carried data: %+v", m)
	}
	if _, ok := measureStage(nil, 0, 1, 1, 1); ok {
		t.Fatalf("empty timeline was reported complete")
	}
}

// TestStageBoundaryStopBattery runs 100 generated staircases and checks the
// stop decision: every completed stage is visited once in order, the walk
// halts exactly at the first vetoing stage, and incomplete boundaries are
// retried rather than skipped.
func TestStageBoundaryStopBattery(t *testing.T) {
	var g lcg = 11
	for i := 0; i < 100; i++ {
		t.Run("stage-boundary-stop", func(t *testing.T) {
			nStages := 1 + g.intn(6)
			stepSec := 1 + g.intn(4)
			steps := make([]int, nStages)
			for j := range steps {
				steps[j] = 1 + g.intn(200)
			}
			step := &stepProfile{steps: steps, stepDur: time.Duration(stepSec) * time.Second, dur: time.Duration(nStages*stepSec) * time.Second}
			samples := genSamples(&g, nStages*stepSec)

			// Veto at a random stage, or never (veto == nStages+1).
			veto := 1 + g.intn(nStages+1)
			var seen []int
			observer := func(m StageMeasurement) bool {
				seen = append(seen, m.Stage)
				if m.Stage != len(seen) {
					t.Errorf("visited stage %d after %d stages", m.Stage, len(seen)-1)
				}
				if m.Users != steps[m.Stage-1] {
					t.Errorf("stage %d users = %d, want %d", m.Stage, m.Users, steps[m.Stage-1])
				}
				return m.Stage < veto
			}
			checked := 0
			stopped := stageBoundaryStop(step, observer, samples, &checked)
			wantStopped := veto <= nStages
			if stopped != wantStopped {
				t.Fatalf("stopped = %v, want %v (veto %d, %d stages)", stopped, wantStopped, veto, nStages)
			}
			wantVisited := veto
			if wantVisited > nStages {
				wantVisited = nStages
			}
			if len(seen) != wantVisited {
				t.Fatalf("visited %d stages %v, want %d", len(seen), seen, wantVisited)
			}
			if checked != wantVisited {
				t.Fatalf("checked = %d, want %d", checked, wantVisited)
			}

			// A second call must never re-decide a stage: an always-accept
			// observer only sees stages after the ones already checked.
			before := checked
			var again []int
			if stageBoundaryStop(step, func(m StageMeasurement) bool {
				again = append(again, m.Stage)
				return true
			}, samples, &checked) {
				t.Fatalf("accepting observer stopped the walk")
			}
			for _, st := range again {
				if st <= before {
					t.Fatalf("second call re-visited stage %d (already checked %d)", st, before)
				}
			}
			if checked != nStages {
				t.Fatalf("after accepting retry checked = %d, want %d", checked, nStages)
			}
		})
	}
}

// TestStageBoundaryStopRetriesIncomplete pins that a late timeline sample
// delays the decision instead of skipping the stage.
func TestStageBoundaryStopRetriesIncomplete(t *testing.T) {
	step := &stepProfile{steps: []int{5, 10}, stepDur: 2 * time.Second, dur: 4 * time.Second}
	calls := 0
	observer := func(m StageMeasurement) bool {
		calls++
		return true
	}
	checked := 0
	// Only the first stage's end sample exists.
	samples := []metrics.TimelineSample{
		{Second: 1, Requests: 10, P99MS: 10},
		{Second: 2, Requests: 20, P99MS: 10},
	}
	if stageBoundaryStop(step, observer, samples, &checked) {
		t.Fatalf("unexpected stop")
	}
	if checked != 1 || calls != 1 {
		t.Fatalf("checked = %d, calls = %d, want 1, 1", checked, calls)
	}
	// Now the second stage's sample arrives; the retry decides stage 2.
	samples = append(samples, metrics.TimelineSample{Second: 3, Requests: 30, P99MS: 10}, metrics.TimelineSample{Second: 4, Requests: 40, P99MS: 10})
	if stageBoundaryStop(step, observer, samples, &checked) {
		t.Fatalf("unexpected stop on retry")
	}
	if checked != 2 || calls != 2 {
		t.Fatalf("after retry checked = %d, calls = %d, want 2, 2", checked, calls)
	}
}

// TestStageBoundaryStopZeroLength pins that a sub-second stage length never
// loops or divides by zero.
func TestStageBoundaryStopZeroLength(t *testing.T) {
	step := &stepProfile{steps: []int{5}, stepDur: 500 * time.Millisecond, dur: time.Second}
	checked := 0
	if stageBoundaryStop(step, func(StageMeasurement) bool { return false }, nil, &checked) {
		t.Fatalf("sub-second stage stopped the run")
	}
	if checked != 0 {
		t.Fatalf("checked advanced to %d", checked)
	}
}

// TestMeasureStageIgnoresPartialTail pins that the synthetic final sample
// never completes a stage: it carries cumulative totals but only a fraction of
// a second.
func TestMeasureStageIgnoresPartialTail(t *testing.T) {
	samples := []metrics.TimelineSample{
		{Second: 1, Requests: 10, P99MS: 5},
		{Second: 2, Requests: 25, Errors: 3, P99MS: 5000, Partial: true},
	}
	m, ok := measureStage(samples, 1, 2, 2, 9)
	if ok {
		t.Fatalf("partial tail completed stage 2: %+v", m)
	}
	if m.Requests != 0 || m.P99MS != 0 {
		t.Fatalf("incomplete stage carried data: %+v", m)
	}
}
