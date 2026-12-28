package config

import "testing"

// TestFindLimitStepsBattery checks 100 generated plans: the first stage is the
// requested start (clamped to 1), the plan strictly increases, every step
// after the first is at most double the previous (capped at MaxUsers), the
// length never exceeds the requested stages, and every plan is accepted by
// Normalize.
func TestFindLimitStepsBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("find-limit", func(t *testing.T) {
			start := i * 37 % 5000 // includes 0 and values near MaxUsers
			stages := 1 + i%8
			steps := FindLimitSteps(start, stages)
			if len(steps) == 0 || len(steps) > stages {
				t.Fatalf("len = %d, want 1..%d", len(steps), stages)
			}
			wantFirst := start
			if wantFirst < 1 {
				wantFirst = 1
			}
			if steps[0] != wantFirst {
				t.Fatalf("first stage = %d, want %d", steps[0], wantFirst)
			}
			for j, u := range steps {
				if u < 1 || u > MaxUsers {
					t.Fatalf("stage %d = %d, outside 1..%d", j, u, MaxUsers)
				}
				if j > 0 {
					prev := steps[j-1]
					if u <= prev {
						t.Fatalf("plan is not strictly increasing at %d: %d -> %d", j, prev, u)
					}
					if u > prev*2 && u != MaxUsers {
						t.Fatalf("stage %d jumped from %d to %d", j, prev, u)
					}
				}
			}
			p := Profile{Type: ProfileStep, Steps: steps, StepDuration: 1, StopOnCrash: true}
			if err := p.Normalize(); err != nil {
				t.Fatalf("Normalize(%v): %v", steps, err)
			}
		})
	}
}

// TestFindLimitStepsLargeStagesStaysSmall pins that a huge stages request is
// not turned into a proportional allocation: the ladder stops at MaxUsers, so
// the result and its capacity must stay tiny. 1e6 stages used to allocate
// 8 MiB (and 1e9 would have asked for 8 GiB and killed the process).
func TestFindLimitStepsLargeStagesStaysSmall(t *testing.T) {
	steps := FindLimitSteps(10, 1_000_000)
	if len(steps) > 32 {
		t.Fatalf("len = %d, want <= 32 (the ladder stops at MaxUsers)", len(steps))
	}
	if cap(steps) > 32 {
		t.Fatalf("cap = %d, want <= 32: the capacity hint must not scale with stages", cap(steps))
	}
	if steps[len(steps)-1] != MaxUsers {
		t.Fatalf("last stage = %d, want MaxUsers (%d)", steps[len(steps)-1], MaxUsers)
	}
}

// TestStopOnCrashValidation pins that the flag is accepted on the step profile
// and rejected everywhere else.
func TestStopOnCrashValidation(t *testing.T) {
	ok := Profile{Type: ProfileStep, Steps: []int{1, 2}, StepDuration: 1, StopOnCrash: true}
	if err := ok.Normalize(); err != nil {
		t.Fatalf("step + stop_on_crash: %v", err)
	}
	for _, typ := range []string{ProfileSteady, ProfileSoak, ProfileLinearRamp, ProfileSpike, ProfileWave, ProfileConstantRPS} {
		p := Profile{Type: typ, Users: 5, Duration: 5, TargetRPS: 10, StopOnCrash: true}
		if err := p.Normalize(); err == nil {
			t.Fatalf("%s + stop_on_crash was accepted", typ)
		}
	}
}
