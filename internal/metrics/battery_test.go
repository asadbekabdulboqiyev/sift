package metrics

import (
	"math/rand"
	"testing"
	"time"
)

// TestHistogramBattery feeds 100 random samples into the histogram and checks
// the counters and percentiles against a plain-slice reference: exact count,
// sum, min, max and clamp count, a monotone percentile curve, average within
// the observed range, and cumulative buckets that end at the total.
func TestHistogramBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("histogram", func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			var h Histogram
			var ref []uint64
			var sum uint64
			clamped := uint64(0)
			n := 1 + rng.Intn(50)
			for j := 0; j < n; j++ {
				var d time.Duration
				switch j % 7 {
				case 0:
					d = -time.Duration(rng.Intn(1000)) // negative is recorded as 0
				case 1:
					d = time.Duration(maxTrackable) + time.Duration(rng.Intn(1000)) // clamped
				default:
					d = time.Duration(rng.Intn(1_000_000))
				}
				var ns uint64
				if d > 0 {
					ns = uint64(d.Nanoseconds())
				}
				if ns > maxTrackable {
					clamped++
				}
				h.Add(d)
				ref = append(ref, ns)
				sum += ns
			}
			s := h.Snapshot()
			if s.Count != uint64(len(ref)) || h.Count() != uint64(len(ref)) {
				t.Fatalf("count = %d/%d, want %d", s.Count, h.Count(), len(ref))
			}
			if s.Sum != sum || s.Clamped != clamped {
				t.Fatalf("sum/clamped = %d/%d, want %d/%d", s.Sum, s.Clamped, sum, clamped)
			}
			// Zero (from a negative duration) is deliberately not tracked as
			// the minimum: see TestHistogramNegativeDurations.
			min, max := uint64(0), ref[0]
			for _, v := range ref {
				if v > 0 && (min == 0 || v < min) {
					min = v
				}
				if v > max {
					max = v
				}
			}
			if s.Min != time.Duration(min) || s.Max != time.Duration(max) {
				t.Fatalf("min/max = %v/%v, want %v/%v", s.Min, s.Max, time.Duration(min), time.Duration(max))
			}
			if wantAvg := time.Duration(sum / uint64(len(ref))); s.Average != wantAvg {
				t.Fatalf("average = %v, want %v", s.Average, wantAvg)
			}
			// Zero samples are counted in the average but not in the minimum,
			// so the average can sit below Min; it can never exceed Max.
			if s.Average > s.Max {
				t.Fatalf("average %v above max %v", s.Average, s.Max)
			}
			if s.Percentile(0) != s.Min || s.Percentile(1) != s.Max {
				t.Fatalf("p0/p100 = %v/%v, want min/max", s.Percentile(0), s.Percentile(1))
			}
			prev := time.Duration(-1)
			for _, p := range []float64{0.01, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.999} {
				got := s.Percentile(p)
				if got < prev {
					t.Fatalf("percentile decreased at p=%v: %v -> %v", p, prev, got)
				}
				prev = got
			}
			cum := s.CumulativeBuckets()
			if len(cum) != len(s.Buckets) || cum[len(cum)-1].Count != s.Count {
				t.Fatalf("cumulative buckets do not end at the total: %d != %d", cum[len(cum)-1].Count, s.Count)
			}
			for j := 1; j < len(cum); j++ {
				if cum[j].Count < cum[j-1].Count || cum[j].UpperBound <= cum[j-1].UpperBound {
					t.Fatalf("cumulative bucket %d is not monotone", j)
				}
			}
			// The live percentile must agree with the snapshot for a quiet histogram.
			if got, want := h.Percentile(0.99), s.Percentile(0.99); got != want {
				t.Fatalf("live p99 = %v, snapshot p99 = %v", got, want)
			}
		})
	}
}

// TestSortedHelpersBattery checks 100 random maps: sorted keys are ordered,
// and TopErrors is ordered by count then name, keeps exactly n entries (or all
// for n <= 0), and never invents an entry.
func TestSortedHelpersBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("sorted", func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			codes := map[int]uint64{}
			errs := map[string]uint64{}
			for j := 0; j < 1+rng.Intn(12); j++ {
				codes[100+rng.Intn(500)] = uint64(rng.Intn(10))
				errs[string(rune('a'+rng.Intn(20)))+string(rune('a'+rng.Intn(20)))] = uint64(rng.Intn(10))
			}
			ks := SortedStatusCodes(codes)
			if len(ks) != len(codes) {
				t.Fatalf("status keys = %d, want %d", len(ks), len(codes))
			}
			for j := 1; j < len(ks); j++ {
				if ks[j-1] >= ks[j] {
					t.Fatalf("status codes not strictly ascending at %d", j)
				}
			}
			es := SortedErrors(errs)
			for j := 1; j < len(es); j++ {
				if es[j-1] >= es[j] {
					t.Fatalf("errors not strictly ascending at %d", j)
				}
			}
			n := i % 6 // 0..5; 0 means "all"
			top := TopErrors(errs, n)
			wantLen := len(errs)
			if n > 0 && n < wantLen {
				wantLen = n
			}
			if len(top) != wantLen {
				t.Fatalf("TopErrors(%d) = %d entries, want %d", n, len(top), wantLen)
			}
			for j := 1; j < len(top); j++ {
				a, b := top[j-1], top[j]
				if a.Count < b.Count || (a.Count == b.Count && a.Name > b.Name) {
					t.Fatalf("TopErrors not ordered at %d: %+v %+v", j, a, b)
				}
			}
			for _, e := range top {
				if errs[e.Name] != e.Count {
					t.Fatalf("TopErrors invented %+v", e)
				}
			}
		})
	}
}

// TestTimelineBattery records 100 random timelines and pins that Snapshot is
// an exact, independent copy: mutating it never changes the recorded data.
func TestTimelineBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run("timeline", func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			var tl Timeline
			var want []TimelineSample
			for sec := 1; sec <= 1+rng.Intn(20); sec++ {
				s := TimelineSample{
					Second: sec, Requests: uint64(sec * (1 + rng.Intn(10))),
					Errors: uint64(rng.Intn(sec)), ActiveUsers: int64(rng.Intn(100)),
					P50MS: float64(rng.Intn(100)), P99MS: float64(100 + rng.Intn(900)),
				}
				tl.Record(s)
				want = append(want, s)
			}
			got := tl.Snapshot()
			if len(got) != len(want) {
				t.Fatalf("snapshot length = %d, want %d", len(got), len(want))
			}
			for j := range want {
				if got[j] != want[j] {
					t.Fatalf("sample %d = %+v, want %+v", j, got[j], want[j])
				}
			}
			got[0].Requests = 999999
			if again := tl.Snapshot(); again[0] != want[0] {
				t.Fatal("Snapshot is not an independent copy")
			}
		})
	}
}
