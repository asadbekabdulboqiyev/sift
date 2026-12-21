package xray

import (
	"strings"
	"testing"
)

func TestAnalyzeDeepNeedsSamples(t *testing.T) {
	v := AnalyzeDeep(DeepInput{
		Latency: []float64{1, 2, 3},
		Deltas:  []ProcDelta{{}, {}, {}},
	}, 300, 100)
	if v.Available {
		t.Fatal("three samples were called available")
	}
	if v.Samples != 3 || !strings.Contains(v.Note, "at least 8") {
		t.Fatalf("verdict = %+v", v)
	}
	v = AnalyzeDeep(DeepInput{Platform: "darwin"}, 300, 100)
	if !strings.Contains(v.Note, "Linux") {
		t.Fatalf("the non-Linux note is missing: %q", v.Note)
	}
}

func TestAnalyzeDeepRanksTheRealCause(t *testing.T) {
	latency := []float64{10, 12, 15, 20, 28, 40, 55, 70, 90, 110}
	deltas := make([]ProcDelta, len(latency))
	for i := range deltas {
		deltas[i] = ProcDelta{
			ListenDrops:     uint64(i * i),
			ContextSwitches: uint64(1000 + (i%3)*10), // noisy, not monotonic
		}
	}
	v := AnalyzeDeep(DeepInput{Latency: latency, Deltas: deltas, Platform: "linux"}, 110, 450)
	if !v.Available {
		t.Fatalf("not available: %+v", v)
	}
	if len(v.Causes) == 0 || v.Causes[0].Metric != "listen_drops" {
		t.Fatalf("causes = %+v, want listen_drops first", v.Causes)
	}
	if !strings.Contains(v.Verdict, "Bottleneck identified") || !strings.Contains(v.Verdict, "450 RPS") {
		t.Fatalf("verdict = %q", v.Verdict)
	}
	if len(v.Metrics) != 2 {
		t.Fatalf("metrics = %+v, want the two non-zero series", v.Metrics)
	}
	// Deterministic.
	again := AnalyzeDeep(DeepInput{Latency: latency, Deltas: deltas, Platform: "linux"}, 110, 450)
	if again.Verdict != v.Verdict || len(again.Causes) != len(v.Causes) {
		t.Fatalf("two runs differ: %q vs %q", v.Verdict, again.Verdict)
	}
}

func TestAnalyzeDeepDropsConstantMetrics(t *testing.T) {
	latency := make([]float64, 8)
	deltas := make([]ProcDelta, 8)
	for i := range latency {
		latency[i] = float64(i)
		deltas[i] = ProcDelta{IOWaitJiffies: uint64(i * 2)}
	}
	v := AnalyzeDeep(DeepInput{Latency: latency, Deltas: deltas, Platform: "linux"}, 7, 10)
	if len(v.Metrics) != 1 || v.Metrics[0].Name != "iowait_jiffies" {
		t.Fatalf("metrics = %+v", v.Metrics)
	}
	if v.Metrics[0].Total != 56 || v.Metrics[0].Peak != 14 {
		t.Fatalf("summary = %+v", v.Metrics[0])
	}
}
