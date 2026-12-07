package engine

import (
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

func TestStepProfileClimbsThroughStages(t *testing.T) {
	p, err := buildProfile(config.Profile{
		Type:         config.ProfileStep,
		Steps:        []int{5, 10, 20},
		StepDuration: 10,
		Duration:     30,
	})
	if err != nil {
		t.Fatalf("buildProfile: %v", err)
	}
	cases := []struct {
		at   time.Duration
		want int
	}{
		{0, 5},
		{9 * time.Second, 5},
		{10 * time.Second, 10},
		{19 * time.Second, 10},
		{20 * time.Second, 20},
		{29 * time.Second, 20},
		{30 * time.Second, 20}, // clamped, never out of range
	}
	for _, tc := range cases {
		if got := p.ConcurrencyAt(tc.at); got != tc.want {
			t.Errorf("ConcurrencyAt(%s) = %d, want %d", tc.at, got, tc.want)
		}
	}
	if got := p.MaxConcurrency(); got != 20 {
		t.Errorf("MaxConcurrency = %d, want 20", got)
	}
	if got := p.Duration(); got != 30*time.Second {
		t.Errorf("Duration = %s, want 30s", got)
	}
}

func TestStepProfileEmptyPlanIsSafe(t *testing.T) {
	p := &stepProfile{dur: time.Second}
	if got := p.ConcurrencyAt(0); got != 1 {
		t.Errorf("empty plan concurrency = %d, want 1", got)
	}
	if got := p.MaxConcurrency(); got != 1 {
		t.Errorf("empty plan max = %d, want 1", got)
	}
}
