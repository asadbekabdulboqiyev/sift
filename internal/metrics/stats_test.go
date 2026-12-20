package metrics

// stats_test.go - the Jitter estimate (standard deviation of latency).

import (
	"testing"
	"time"
)

func TestSnapshotStdDev(t *testing.T) {
	t.Parallel()
	// A tight distribution has a tiny deviation.
	tight := &Histogram{}
	for i := 0; i < 1000; i++ {
		tight.Add(10 * time.Millisecond)
	}
	snapTight := tight.Snapshot()
	if sd := snapTight.StdDev(); sd > time.Millisecond {
		t.Fatalf("tight distribution jitter = %v, want < 1ms", sd)
	}
	// A bimodal distribution has a large one.
	spread := &Histogram{}
	for i := 0; i < 500; i++ {
		spread.Add(time.Millisecond)
		spread.Add(100 * time.Millisecond)
	}
	snapSpread := spread.Snapshot()
	if sd := snapSpread.StdDev(); sd < 30*time.Millisecond {
		t.Fatalf("bimodal distribution jitter = %v, want > 30ms", sd)
	}
	// Empty is zero.
	empty := (&Histogram{}).Snapshot()
	if sd := empty.StdDev(); sd != 0 {
		t.Fatalf("empty jitter = %v, want 0", sd)
	}
}
