package engine

import (
	"testing"
	"time"
)

// TestStepProfileBattery checks 100 generated staircases against the
// invariants the capacity report relies on: the concurrency inside stage i is
// exactly steps[i], the staircase never decreases, the maximum is the highest
// stage, and the duration is what the config asked for. Each case is its own
// subtest so a regression names the exact plan.
func TestStepProfileBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		// A real staircase only climbs; the profile must follow it exactly.
		steps := make([]int, 1+i%8)
		for j := range steps {
			if j == 0 {
				steps[j] = 1 + i%5
			} else {
				steps[j] = steps[j-1] + 1 + (i+j)%5
			}
		}
		stepDur := time.Duration(1+(i%7)) * time.Second
		total := time.Duration(i%9) * time.Second
		p := &stepProfile{steps: steps, stepDur: stepDur, dur: total}

		t.Run("stage-hold", func(t *testing.T) {
			for s, want := range steps {
				// Anywhere strictly inside the stage must hold exactly that stage.
				at := time.Duration(s)*stepDur + stepDur/2
				if got := p.ConcurrencyAt(at); got != want {
					t.Fatalf("stage %d at %v: concurrency = %d, want %d", s, at, got, want)
				}
				// The stage boundary belongs to the next stage.
				if got := p.ConcurrencyAt(time.Duration(s) * stepDur); got != want {
					t.Fatalf("boundary %d: concurrency = %d, want %d", s, got, want)
				}
			}
		})

		t.Run("monotone-and-max", func(t *testing.T) {
			prev := 0
			for elapsed := time.Duration(0); elapsed <= time.Duration(len(steps))*stepDur+stepDur; elapsed += stepDur / 3 {
				got := p.ConcurrencyAt(elapsed)
				if got < prev {
					t.Fatalf("concurrency dropped from %d to %d at %v", prev, got, elapsed)
				}
				prev = got
			}
			wantMax := 0
			for _, u := range steps {
				if u > wantMax {
					wantMax = u
				}
			}
			if got := p.MaxConcurrency(); got != wantMax {
				t.Fatalf("max = %d, want %d", got, wantMax)
			}
			if got := p.Duration(); got != total {
				t.Fatalf("duration = %v, want %v", got, total)
			}
		})

		t.Run("follows-plan-exactly", func(t *testing.T) {
			// Even a plan that is not a real staircase is executed as written;
			// the profile never silently reorders or clamps stages.
			odd := &stepProfile{steps: []int{10, 3, 7}, stepDur: time.Second, dur: 3 * time.Second}
			for s, want := range odd.steps {
				if got := odd.ConcurrencyAt(time.Duration(s)*time.Second + 500*time.Millisecond); got != want {
					t.Fatalf("stage %d = %d, want %d", s, got, want)
				}
			}
			if got := odd.MaxConcurrency(); got != 10 {
				t.Fatalf("max = %d, want 10", got)
			}
		})

		t.Run("edges", func(t *testing.T) {
			if got := p.ConcurrencyAt(-time.Second); got != steps[0] {
				t.Fatalf("negative elapsed = %d, want the first stage %d", got, steps[0])
			}
			// Past the end the last stage is held, never an out-of-range index.
			far := time.Duration(len(steps)+50) * stepDur
			if got := p.ConcurrencyAt(far); got != steps[len(steps)-1] {
				t.Fatalf("far elapsed = %d, want the last stage %d", got, steps[len(steps)-1])
			}
		})
	}
}

// TestStepProfileEmptyBattery pins the degenerate profiles: an empty plan must
// still report one user for the engine, and a zero step duration must not
// panic or index past the plan.
func TestStepProfileEmptyBattery(t *testing.T) {
	cases := []struct {
		name string
		p    *stepProfile
	}{
		{"empty", &stepProfile{}},
		{"empty-with-duration", &stepProfile{stepDur: time.Second, dur: time.Minute}},
		{"zero-step-duration", &stepProfile{steps: []int{5, 10, 15}}},
		{"single-stage", &stepProfile{steps: []int{7}, stepDur: time.Second, dur: time.Minute}},
	}
	for i := 0; i < 100; i++ {
		c := cases[i%len(cases)]
		t.Run(c.name, func(t *testing.T) {
			if got := c.p.ConcurrencyAt(time.Duration(i) * time.Second); got < 1 {
				t.Fatalf("concurrency = %d, want at least 1", got)
			}
			if got := c.p.MaxConcurrency(); got < 1 {
				t.Fatalf("max = %d, want at least 1", got)
			}
			_ = c.p.Duration()
		})
	}
}
