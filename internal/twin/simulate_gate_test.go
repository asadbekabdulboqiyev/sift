package twin

import (
	"strings"
	"testing"
)

// TestSimulateRefusesInsufficientCapacity: a model whose Capacity the
// fitter marked INSUFFICIENT_DATA must be refused, even though the legacy
// Curve.CapacityRPS is populated (audit C2).
func TestSimulateRefusesInsufficientCapacity(t *testing.T) {
	m := fittedModel(t)
	m.Capacity.Status = CapacityInsufficient
	m.Capacity.SustainableRPS = nil
	m.Capacity.SustainableInterval = nil

	if _, err := Simulate(m, openScenario(), 42); err == nil {
		t.Fatal("Simulate on INSUFFICIENT_DATA model succeeded; want refusal")
	} else if !strings.Contains(err.Error(), "insufficient data") {
		t.Fatalf("error = %v, want insufficient-data refusal", err)
	}
}

// TestSimulateRefusesInsufficientConfidence: ConfidenceV2.Sufficient=false
// (with capacity present) must also refuse.
func TestSimulateRefusesInsufficientConfidence(t *testing.T) {
	m := fittedModel(t)
	if m.ConfidenceV2 == nil {
		t.Skip("fitted model has no ConfidenceV2")
	}
	m.ConfidenceV2.Sufficient = false
	if m.ConfidenceV2.Level == ConfidenceHighLabel {
		m.ConfidenceV2.Level = ConfidenceMediumLabel // Validate: HIGH requires sufficient
	}

	if _, err := Simulate(m, openScenario(), 42); err == nil {
		t.Fatal("Simulate on insufficient-confidence model succeeded; want refusal")
	} else if !strings.Contains(err.Error(), "insufficient data") {
		t.Fatalf("error = %v, want insufficient-data refusal", err)
	}
}

// TestSimulateAllowsSufficientModel is the control: the unmodified fitted
// model (60k requests / 60s) still simulates.
func TestSimulateAllowsSufficientModel(t *testing.T) {
	m := fittedModel(t)
	res, err := Simulate(m, openScenario(), 42)
	if err != nil {
		t.Fatalf("Simulate on sufficient model: %v", err)
	}
	if !res.Simulated {
		t.Fatal("sufficient model result must be Simulated=true")
	}
}

// TestSustainableIntervalHasNoClaimedLevel: the heuristic band must not
// masquerade as a calibrated 95% interval (audit C3).
func TestSustainableIntervalHasNoClaimedLevel(t *testing.T) {
	m := fittedModel(t)
	if m.Capacity == nil || m.Capacity.SustainableInterval == nil {
		t.Skip("no sustainable interval on fitted model")
	}
	if lvl := m.Capacity.SustainableInterval.Level; lvl != 0 {
		t.Fatalf("heuristic interval Level = %v, want 0 (unclaimed until calibrated)", lvl)
	}
}
