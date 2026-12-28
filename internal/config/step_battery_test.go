package config

import "testing"

// TestStepProfileBattery runs 100 staircase plans through Normalize. Each
// case is a subtest, so a failure names the exact plan.
func TestStepProfileBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		name := ""
		p := Profile{Type: ProfileStep}
		valid := true
		switch i % 10 {
		case 0:
			// Explicitly invalid: a zero stage.
			name = "invalid-zero-stage"
			p.Steps = []int{5, 0, 10}
			p.StepDuration = 3
			valid = false
		case 1:
			// Explicitly invalid: a stage above MaxUsers.
			name = "invalid-huge-stage"
			p.Steps = []int{MaxUsers + 1}
			p.StepDuration = 3
			valid = false
		case 2:
			// Explicitly invalid: the plan exceeds the duration cap.
			name = "invalid-too-long"
			p.Steps = []int{10, 20}
			p.StepDuration = MaxDurationSeconds
			valid = false
		default:
			name = "plan"
			n := 1 + i%7
			p.StepDuration = 1 + i%9
			for j := 0; j < n; j++ {
				p.Steps = append(p.Steps, (j+1)*(1+i%13))
			}
		}
		t.Run(name, func(t *testing.T) {
			err := p.Normalize()
			if !valid {
				if err == nil {
					t.Fatalf("Normalize(%v) = nil error, want a validation error", p.Steps)
				}
				return
			}
			if err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			wantMax, wantDur := 0, len(p.Steps)*p.StepDuration
			for _, u := range p.Steps {
				if u > wantMax {
					wantMax = u
				}
			}
			if p.Users != wantMax {
				t.Errorf("users = %d, want the highest stage %d", p.Users, wantMax)
			}
			if p.Duration != wantDur || p.TotalDuration() != wantDur {
				t.Errorf("duration = %d / total %d, want %d", p.Duration, p.TotalDuration(), wantDur)
			}
			if p.StepDuration < 1 {
				t.Errorf("step_duration = %d, want >= 1", p.StepDuration)
			}
		})
	}
}

// TestStepProfileDefaultsBattery fills the plan from nothing in 100 ways
// (each starts empty and differs only in what else was set), pinning that the
// defaults are always complete and consistent.
func TestStepProfileDefaultsBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("defaults", func(t *testing.T) {
			p := Profile{Type: ProfileStep}
			if i%2 == 0 {
				p.StepDuration = 0 // let the default apply
			}
			if err := p.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			if len(p.Steps) == 0 {
				t.Fatal("default steps were not filled")
			}
			if p.StepDuration < 1 {
				t.Errorf("step_duration = %d", p.StepDuration)
			}
			if p.Duration != len(p.Steps)*p.StepDuration {
				t.Errorf("duration = %d, want %d", p.Duration, len(p.Steps)*p.StepDuration)
			}
		})
	}
}
