package coordinator

import (
	"math"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/config"
	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

type slaField struct {
	name string
	set  func(*config.SLA, float64)
	get  func(*distproto.SLA) float64
}

func slaFields() []slaField {
	return []slaField{
		{"max_p99_ms", func(s *config.SLA, v float64) { s.MaxP99Ms = v }, func(s *distproto.SLA) float64 { return s.MaxP99Ms }},
		{"max_avg_ms", func(s *config.SLA, v float64) { s.MaxAvgMs = v }, func(s *distproto.SLA) float64 { return s.MaxAvgMs }},
		{"max_error_rate_pct", func(s *config.SLA, v float64) { s.MaxErrorRatePct = v }, func(s *distproto.SLA) float64 { return s.MaxErrorRatePct }},
		{"min_rps", func(s *config.SLA, v float64) { s.MinRPS = v }, func(s *distproto.SLA) float64 { return s.MinRps }},
	}
}

// The conversion guard used `<= 0`. NaN answers false to `<= 0`, so a bad
// threshold was forwarded to the wire as a real budget. The wire value must be
// finite, invalid, and must keep the gate present so the worker fails closed.
func TestScenarioToProtoNonFiniteSLAThresholdFailsClosed(t *testing.T) {
	for _, field := range slaFields() {
		for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
			t.Run(field.name+"="+formatSLAValue(v), func(t *testing.T) {
				// Arrange
				sc := &config.Scenario{SLA: &config.SLA{}}
				field.set(sc.SLA, v)

				// Act
				protoSC := ScenarioToProto(sc)

				// Assert: the gate was not silently dropped.
				if protoSC.Sla == nil {
					t.Fatal("Sla = nil; invalid threshold silently disabled the gate")
				}
				got := field.get(protoSC.Sla)
				if math.IsNaN(got) || math.IsInf(got, 0) {
					t.Fatalf("Sla.%s = %v; non-finite value leaked onto the wire", field.name, got)
				}
				if got >= 0 {
					t.Fatalf("Sla.%s = %v; want a negative sentinel that cannot pass a gate", field.name, got)
				}

				// Assert: the reconstructed scenario still fails at evaluation.
				back, ok := ScenarioFromProto(protoSC)
				if !ok || back.SLA == nil {
					t.Fatalf("round trip lost the SLA: ok=%v, sla=%+v", ok, back)
				}
				checks := report.EvaluateSLA(&report.Report{}, back.SLA)
				if len(checks) != 1 {
					t.Fatalf("checks = %d, want 1 (gate must not disappear)", len(checks))
				}
				if checks[0].Pass {
					t.Errorf("check passed with invalid threshold %v: %+v", v, checks[0])
				}
			})
		}
	}
}

// A NaN in one field must not hide a valid threshold that shares the SLA.
func TestScenarioToProtoNaNAlongsideValidSLAThreshold(t *testing.T) {
	// Arrange
	sc := &config.Scenario{SLA: &config.SLA{MaxP99Ms: math.NaN(), MinRPS: 500}}

	// Act
	sla := ScenarioToProto(sc).Sla

	// Assert
	if sla == nil {
		t.Fatal("Sla = nil; NaN dropped the whole gate")
	}
	if math.IsNaN(sla.MaxP99Ms) || sla.MaxP99Ms >= 0 {
		t.Errorf("Sla.MaxP99Ms = %v; want a finite negative sentinel", sla.MaxP99Ms)
	}
	if sla.MinRps != 500 {
		t.Errorf("Sla.MinRps = %v, want 500 (valid threshold was altered)", sla.MinRps)
	}
}

// Finite thresholds keep their exact values; emptiness means exactly zero.
func TestScenarioToProtoFiniteSLAUnchanged(t *testing.T) {
	// Arrange
	sc := &config.Scenario{SLA: &config.SLA{MaxP99Ms: 100, MaxAvgMs: 50, MaxErrorRatePct: 1, MinRPS: 10}}

	// Act
	sla := ScenarioToProto(sc).Sla

	// Assert
	if sla == nil {
		t.Fatal("Sla = nil for a configured SLA")
	}
	if sla.MaxP99Ms != 100 || sla.MaxAvgMs != 50 || sla.MaxErrorRatePct != 1 || sla.MinRps != 10 {
		t.Fatalf("finite thresholds changed: %+v", sla)
	}
}

func TestScenarioToProtoEmptySLAStillAbsent(t *testing.T) {
	// Arrange / Act
	protoSC := ScenarioToProto(&config.Scenario{SLA: &config.SLA{}})

	// Assert
	if protoSC.Sla != nil {
		t.Errorf("Sla = %+v, want nil when no threshold is configured", protoSC.Sla)
	}
}

// Negative values also answered true to `<= 0` and vanished from the wire.
func TestScenarioToProtoNegativeSLAThresholdNotDropped(t *testing.T) {
	// Arrange
	sc := &config.Scenario{SLA: &config.SLA{MinRPS: -5}}

	// Act
	protoSC := ScenarioToProto(sc)

	// Assert
	if protoSC.Sla == nil {
		t.Fatal("Sla = nil; a negative threshold silently disabled the gate")
	}
	back, ok := ScenarioFromProto(protoSC)
	if !ok || back.SLA == nil {
		t.Fatalf("round trip lost the SLA: ok=%v", ok)
	}
	checks := report.EvaluateSLA(&report.Report{}, back.SLA)
	if len(checks) != 1 || checks[0].Pass {
		t.Fatalf("negative threshold checks = %+v; want one failing check", checks)
	}
}

func formatSLAValue(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		return "finite"
	}
}
