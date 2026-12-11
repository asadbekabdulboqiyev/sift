package twin

// real_staircase_test.go - the first staged fixture measured on a real server.
//
// Recorded 2026-12-11 on a Node.js HTTP server (one event loop, CPU-bound
// handler) with `sift run --steps 8,16,32,64 --step-duration 4`, after the
// sampler fix. It is a real staircase report, not a synthetic one: the
// analytic harness lives in heldout_harness_test.go. The reference for the
// capacity estimate is the achieved throughput of the highest usable stage -
// at saturation that is the service rate, measured, not modelled.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

func TestStagedFitOnRealStaircase(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "node_staircase.json")) // #nosec G304 -- fixed test fixture path
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var rep report.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	// The reference: the top usable stage's achieved throughput.
	var ref float64
	for _, st := range report.StagePoints(rep) {
		if st.Verdict != "crash" && st.Verdict != "unknown" && st.RPS > ref {
			ref = st.RPS
		}
	}
	if ref <= 0 {
		t.Fatalf("fixture has no usable stage: %+v", report.StagePoints(rep))
	}

	m, staged, err := FitStaged(rep, FitOptions{})
	if err != nil {
		t.Fatalf("FitStaged: %v", err)
	}
	if !staged {
		t.Fatal("a real saturating staircase did not take the staged path (the sampler race used to cause exactly this)")
	}
	ratio := m.Curve.CapacityRPS / ref
	t.Logf("real staircase: capacity=%.1f ref(top stage)=%.1f ratio=%.3f interval=[%.1f, %.1f]",
		m.Curve.CapacityRPS, ref, ratio, m.Curve.CapacityLowRPS, m.Curve.CapacityHighRPS)
	if ratio < 0.95 || ratio > 1.2 {
		t.Fatalf("capacity ratio %.3f outside [0.95,1.2] of the measured saturation throughput", ratio)
	}
	if !(m.Curve.CapacityLowRPS <= ref && ref <= m.Curve.CapacityHighRPS) {
		t.Fatalf("interval [%.1f, %.1f] does not contain the measured saturation throughput %.1f",
			m.Curve.CapacityLowRPS, m.Curve.CapacityHighRPS, ref)
	}
}
