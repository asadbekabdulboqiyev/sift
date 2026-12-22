package mastercmd

import (
	"math"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
)

// A malformed threshold must never be treated as "no SLA configured": that
// used to disable the gate instead of failing it.
func TestSLAEmptyIsFailClosedForInvalidThresholds(t *testing.T) {
	cases := []struct {
		name string
		sla  *config.SLA
		want bool
	}{
		{name: "nil", sla: nil, want: true},
		{name: "all zero", sla: &config.SLA{}, want: true},
		{name: "valid", sla: &config.SLA{MaxP99Ms: 250}, want: false},
		{name: "NaN", sla: &config.SLA{MaxP99Ms: math.NaN()}, want: false},
		{name: "positive infinity", sla: &config.SLA{MinRPS: math.Inf(1)}, want: false},
		{name: "negative infinity", sla: &config.SLA{MaxErrorRatePct: math.Inf(-1)}, want: false},
		{name: "negative budget", sla: &config.SLA{MaxAvgMs: -1}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := slaEmpty(tc.sla); got != tc.want {
				t.Fatalf("slaEmpty(%+v) = %v, want %v", tc.sla, got, tc.want)
			}
		})
	}
}
