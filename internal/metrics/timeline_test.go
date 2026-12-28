package metrics

// timeline_test.go - the timeline is the evidence a staircase fit is built
// from: a lost second at a stage boundary makes the twin blind to that stage.

import (
	"testing"
	"time"
)

// TestSamplingKeepsTheLastCompleteSecond: a run that ends on a second boundary
// must have a non-partial sample for that second, whether or not the ticker
// won its race with the run end. The elapsed time decides.
func TestSamplingKeepsTheLastCompleteSecond(t *testing.T) {
	tel := &Telemetry{Start: time.Now()}
	var tl Timeline
	done := make(chan struct{})
	StartSampling(tel, &tl, done)

	time.Sleep(2005 * time.Millisecond)
	close(done)

	// The sampler records from its own goroutine; wait for the record.
	deadline := time.Now().Add(2 * time.Second)
	for {
		last := 0
		for _, s := range tl.Snapshot() {
			if !s.Partial && s.Second > last {
				last = s.Second
			}
		}
		if last >= 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeline lost the complete second 2 (last non-partial = %d): %+v", last, tl.Snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSnapshotIsOrderedBySecond: the sampler and the final partial record run
// concurrently, so appends can interleave; consumers assume prefix order.
func TestSnapshotIsOrderedBySecond(t *testing.T) {
	var tl Timeline
	tl.Record(TimelineSample{Second: 3})
	tl.Record(TimelineSample{Second: 1})
	tl.Record(TimelineSample{Second: 2, Partial: true})

	got := tl.Snapshot()
	for i, s := range got {
		if s.Second != i+1 {
			t.Fatalf("Snapshot[%d] = second %d, want %d: %+v", i, s.Second, i+1, got)
		}
	}
}
