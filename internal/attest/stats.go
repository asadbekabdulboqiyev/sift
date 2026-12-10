package attest

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strconv"

	"github.com/asadbekabdulboqiyev/sift/internal/honesty"
)

// stats.go - recomputing the aggregate statistics the bundle claims
// (counts, error rate, percentiles, histogram) from the sidecar records.
// Verification itself is in verify.go.

// -----------------------------------------------------------------------------
// Aggregation
// -----------------------------------------------------------------------------

// AggregateStats is a summary recomputed from sidecar records.
type AggregateStats struct {
	// Count is the number of records.
	Count uint64
	// SumLatencyNS is the sum of the (possibly corrected) latencies.
	SumLatencyNS uint64
	// MinNS and MaxNS bound the (possibly corrected) latencies.
	MinNS int64
	MaxNS int64
	// Hist is the power-of-two histogram keyed by bucket upper bound.
	Hist map[string]uint64
	// Values holds the (possibly corrected) latencies, sorted ascending.
	Values []int64
}

// AggregateRecords recomputes a summary from records.
//
// windowStartNS, co and rpsMilli control the coordinated-omission correction:
// when co is true each latency is replaced by its corrected value using the
// worker's window start and the planned rate. The worker-level bundle aggregate
// is uncorrected, so it is compared with co=false.
func AggregateRecords(recs []Record, windowStartNS int64, co bool, rpsMilli int64) (AggregateStats, error) {
	st := AggregateStats{Hist: make(map[string]uint64), Values: make([]int64, 0, len(recs))}
	for i := range recs {
		r := recs[i]
		if err := r.Validate(); err != nil {
			return AggregateStats{}, err
		}
		val := r.LatencyNS
		if co {
			corrected, err := honesty.CorrectedLatencyNS(r.StartNS, r.LatencyNS, windowStartNS, r.Seq, rpsMilli)
			if err != nil {
				return AggregateStats{}, err
			}
			val = corrected
		}
		if st.Count == 0 {
			// The first value seeds both bounds; comparing against a zero
			// initialised min would report 0 and comparing on the second value
			// would discard the first entirely.
			st.MinNS, st.MaxNS = val, val
		} else {
			if val < st.MinNS {
				st.MinNS = val
			}
			if val > st.MaxNS {
				st.MaxNS = val
			}
		}
		st.Count++
		if st.SumLatencyNS > math.MaxUint64-uint64(val) { // #nosec G115 -- values are non-negative and within domain bounds
			return AggregateStats{}, errors.New("aggregate: latency sum overflows uint64")
		}
		st.SumLatencyNS += uint64(val) // #nosec G115 -- values are non-negative and within domain bounds
		st.Hist[strconv.FormatInt(BucketUpperNS(val), 10)]++
		st.Values = append(st.Values, val)
	}
	if st.Count == 0 {
		st.Hist = make(map[string]uint64)
		st.Values = nil
		return st, nil
	}
	sort.Slice(st.Values, func(i, j int) bool { return st.Values[i] < st.Values[j] })
	return st, nil
}

// compareWorkerAgg compares a recomputed aggregate against a worker's claim.
func compareWorkerAgg(st AggregateStats, claim WorkerAgg) error {
	switch {
	case st.Count != claim.Count:
		return fmt.Errorf("aggregate: count %d does not match the claimed %d", st.Count, claim.Count)
	case st.SumLatencyNS != claim.SumLatencyNS:
		return fmt.Errorf("aggregate: sum_latency_ns %d does not match the claimed %d", st.SumLatencyNS, claim.SumLatencyNS)
	case st.MinNS != claim.MinNS:
		return fmt.Errorf("aggregate: min_ns %d does not match the claimed %d", st.MinNS, claim.MinNS)
	case st.MaxNS != claim.MaxNS:
		return fmt.Errorf("aggregate: max_ns %d does not match the claimed %d", st.MaxNS, claim.MaxNS)
	case !equalHist(st.Hist, claim.Hist):
		return fmt.Errorf("aggregate: histogram does not match the claim (%d vs %d buckets)", len(st.Hist), len(claim.Hist))
	}
	return nil
}

func equalHist(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// PercentileValue returns the nearest-rank quantile of an ascending sorted
// slice, with the fraction given in parts per million (990_000 for p99). It is
// the recomputation primitive used for the bundle's p50/p95/p99.
func PercentileValue(sorted []int64, ppm int) int64 {
	return honesty.Percentile(sorted, ppm)
}

// BucketUpperNS returns the inclusive upper bound of the power-of-two histogram
// bucket that a latency falls in: (1 << bitLen(latency)) - 1. Latency 0 maps to
// bucket 0, latency 1 to bucket 1, latencies 2..3 to bucket 3, and so on.
func BucketUpperNS(latencyNS int64) int64 {
	if latencyNS <= 0 {
		return 0
	}
	return int64((uint64(1) << bits.Len64(uint64(latencyNS))) - 1) // #nosec G115 -- value is within expected domain bounds
}

// parseBucketUpperNS parses a histogram key and insists it is of the form
// 2^k - 1, so a bundle cannot smuggle in arbitrary buckets.
func parseBucketUpperNS(key string) (int64, error) {
	v, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return 0, errors.New("is not a decimal integer")
	}
	if v < 0 {
		return 0, errors.New("is negative")
	}
	if strconv.FormatInt(v, 10) != key {
		return 0, errors.New("is not canonical decimal")
	}
	u := uint64(v) + 1
	if u == 0 || u&(u-1) != 0 {
		return 0, errors.New("is not of the form 2^k-1")
	}
	return v, nil
}
