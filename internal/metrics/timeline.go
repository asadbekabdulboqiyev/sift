package metrics

import (
	"sort"
	"sync"
	"time"
)

// TimelineSample is one per-second observation of cumulative progress.
type TimelineSample struct {
	Second      int    `json:"second"`
	Requests    uint64 `json:"requests"` // cumulative since start
	Errors      uint64 `json:"errors"`   // cumulative since start
	ActiveUsers int64  `json:"active_users"`
	// P50MS/P99MS describe only the requests seen during this second (the
	// histogram delta), so a slow later stage is not diluted by a fast early
	// one. Omitted when nothing was recorded, so old reports keep their shape.
	P50MS float64 `json:"p50_ms,omitempty"`
	P99MS float64 `json:"p99_ms,omitempty"`
	// Partial marks the synthetic final sample recorded when the run ends: its
	// Second is rounded up, so a stage that only ran for a fraction of a second
	// would otherwise look held to completion.
	Partial bool `json:"partial,omitempty"`
}

// Timeline collects periodic samples in a race-safe slice.
type Timeline struct {
	mu      sync.Mutex
	samples []TimelineSample
}

// Record appends a sample for the given second of the run.
func (tl *Timeline) Record(s TimelineSample) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.samples = append(tl.samples, s)
}

// Snapshot returns a copy of all recorded samples, ordered by second.
//
// The sampler goroutine and the final partial record run concurrently when a
// run ends, so the append order is not guaranteed; consumers (the stage
// analyzer) assume a prefix-ordered timeline.
func (tl *Timeline) Snapshot() []TimelineSample {
	tl.mu.Lock()
	out := make([]TimelineSample, len(tl.samples))
	copy(out, tl.samples)
	tl.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool { return out[i].Second < out[j].Second })
	return out
}

// StartSampling launches a background sampler recording one sample per second
// until done is closed or the context finishes. The final partial second is
// captured by calling StopSampling.
func StartSampling(t *Telemetry, tl *Timeline, done <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		// prev holds the previous cumulative bucket counts, so each sample
		// can describe only its own second; delta is reused to avoid
		// allocating a 254 KB slice every tick.
		var prev []uint64
		delta := make([]uint64, histogramBuckets)
		record := func(second int) {
			sample := TimelineSample{
				Second:      second,
				Requests:    t.TotalRequests(),
				Errors:      t.TotalErrors(),
				ActiveUsers: t.ActiveUsers.Load(),
			}
			if t.Overall != nil && t.Overall.Latency != nil {
				snap := t.Overall.Latency.Snapshot()
				if prev == nil {
					prev = make([]uint64, len(snap.Buckets))
				}
				var count uint64
				for j, n := range snap.Buckets {
					d := n
					if j < len(prev) {
						d -= prev[j]
					}
					delta[j] = d
					count += d
				}
				for j := range prev {
					prev[j] = snap.Buckets[j]
				}
				if count > 0 {
					ds := HistogramSnapshot{Count: count, Buckets: delta}
					sample.P50MS = float64(ds.Percentile(0.50)) / float64(time.Millisecond)
					sample.P99MS = float64(ds.Percentile(0.99)) / float64(time.Millisecond)
				}
			}
			tl.Record(sample)
		}
		for i := 1; ; i++ {
			select {
			case <-done:
				// The ticker races the run end: a run that stops just after a
				// second boundary can lose that tick, and a staircase then
				// loses its final stage entirely (the stage analyzer needs
				// the sample at the stage's end). The elapsed time decides,
				// not the tick: record the complete second that is missing.
				if e := int(t.Elapsed().Seconds()); e >= i {
					record(e)
				}
				return
			case <-ticker.C:
				record(i)
			}
		}
	}()
}
