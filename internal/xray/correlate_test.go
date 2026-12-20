package xray

import (
	"strings"
	"testing"
)

func TestPearson(t *testing.T) {
	if got := Pearson([]float64{1, 2, 3, 4}, []float64{2, 4, 6, 8}); got != 1 {
		t.Fatalf("perfect linear = %v, want 1", got)
	}
	if got := Pearson([]float64{1, 2, 3, 4}, []float64{8, 6, 4, 2}); got != -1 {
		t.Fatalf("perfect anti-linear = %v, want -1", got)
	}
	if got := Pearson([]float64{1, 1, 1, 1}, []float64{1, 2, 3, 4}); got != 0 {
		t.Fatalf("constant series = %v, want 0", got)
	}
	if got := Pearson([]float64{1, 2}, []float64{1}); got != 0 {
		t.Fatalf("length mismatch = %v, want 0", got)
	}
}

func TestSpearmanCatchesMonotonicNonLinear(t *testing.T) {
	// y grows with x but not linearly: Pearson < 1, Spearman == 1.
	xs := []float64{1, 2, 3, 4, 5}
	ys := []float64{1, 8, 27, 64, 125}
	if got := Spearman(xs, ys); got != 1 {
		t.Fatalf("Spearman = %v, want 1", got)
	}
	if got := Pearson(xs, ys); got == 1 {
		t.Fatal("Pearson should not be 1 for a cubic relation")
	}
}

func TestCorrelateRanksTheRealCauseFirst(t *testing.T) {
	latency := []float64{10, 12, 15, 20, 28, 40, 55, 70, 90, 110}
	noise := []float64{3, 1, 4, 1, 5, 9, 2, 6, 5, 3}
	drops := []float64{1, 2, 4, 7, 11, 16, 22, 30, 39, 50}
	causes := []Series{
		{Name: "disk_wait", Values: noise},
		{Name: "accept_queue_drops", Values: drops},
	}
	got := Correlate(latency, causes)
	if len(got) != 2 {
		t.Fatalf("causes = %d, want 2", len(got))
	}
	if got[0].Metric != "accept_queue_drops" {
		t.Fatalf("top cause = %q, want accept_queue_drops", got[0].Metric)
	}
	// Deterministic: a second pass is identical.
	again := Correlate(latency, causes)
	for i := range got {
		if got[i] != again[i] {
			t.Fatalf("run %d differs: %+v vs %+v", i, got[i], again[i])
		}
	}
}

func TestCorrelateNeedsEnoughSamples(t *testing.T) {
	short := []float64{1, 2, 3}
	if got := Correlate(short, []Series{{Name: "x", Values: short}}); len(got) != 0 {
		t.Fatalf("short series produced %v", got)
	}
	if got := Correlate([]float64{1, 2, 3, 4, 5, 6, 7, 8}, []Series{{Name: "x", Values: []float64{1}}}); len(got) != 0 {
		t.Fatalf("length mismatch produced %v", got)
	}
}

func TestVerdict(t *testing.T) {
	if got := Verdict(nil, 900, 300); !strings.Contains(got, "No kernel or host metric") {
		t.Fatalf("empty verdict = %q", got)
	}
	weak := []Cause{{Metric: "ctx_switches", Spearman: 0.3, Score: 0.3}}
	if got := Verdict(weak, 900, 300); !strings.Contains(got, "Weak host correlation") {
		t.Fatalf("weak verdict = %q", got)
	}
	strong := []Cause{{Metric: "accept_queue_drops", Spearman: 0.92, Pearson: 0.88, Score: 0.92}}
	got := Verdict(strong, 1840, 450)
	for _, want := range []string{"Bottleneck identified", "1840 ms", "450 RPS", "accept_queue_drops"} {
		if !strings.Contains(got, want) {
			t.Errorf("verdict %q is missing %q", got, want)
		}
	}
}
