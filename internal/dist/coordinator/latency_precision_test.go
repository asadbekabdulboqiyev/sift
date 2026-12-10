package coordinator

// The distributed wire format carries latencies as int64 milliseconds for
// historical reasons. A loopback p50 is tens of microseconds, so every live
// snapshot and merged report used to show avg/p50/p95/p99 as exactly zero
// while max survived. The *_ns mirrors fix that; these tests pin both the new
// precision and the fallback an older peer still needs.

import (
	"testing"
	"time"

	distproto "github.com/asadbekabdulboqiyev/sift/internal/dist/proto"
	"github.com/asadbekabdulboqiyev/sift/internal/report"
)

func TestLatencyFromProtoPrefersNanoseconds(t *testing.T) {
	p := &distproto.LatencyPercentiles{
		P50Ms: 0, P50Ns: 50_000, // 50µs: truncated to 0ms before
		AvgMs: 0, AvgNs: 40_000,
		MaxMs: 1, MaxNs: 900_000,
		MinMs: 0, MinNs: 10_000,
	}
	min, avg, max, p50, _, _ := latencyFromProto(p)
	if p50 != 50*time.Microsecond {
		t.Errorf("p50 = %v, want 50µs", p50)
	}
	if avg != 40*time.Microsecond {
		t.Errorf("avg = %v, want 40µs", avg)
	}
	if max != 900*time.Microsecond {
		t.Errorf("max = %v, want 900µs", max)
	}
	if min != 10*time.Microsecond {
		t.Errorf("min = %v, want 10µs", min)
	}
}

func TestLatencyFromProtoFallsBackToMilliseconds(t *testing.T) {
	// An older peer fills only the millisecond fields.
	p := &distproto.LatencyPercentiles{P50Ms: 2, AvgMs: 3, MaxMs: 9}
	_, avg, max, p50, _, _ := latencyFromProto(p)
	if p50 != 2*time.Millisecond || avg != 3*time.Millisecond || max != 9*time.Millisecond {
		t.Errorf("legacy fallback = p50 %v avg %v max %v", p50, avg, max)
	}
	min, avg, max, p50, p95, p99 := latencyFromProto(nil)
	if min != 0 || avg != 0 || max != 0 || p50 != 0 || p95 != 0 || p99 != 0 {
		t.Errorf("nil latency = %v %v %v %v %v %v, want zeros", min, avg, max, p50, p95, p99)
	}
}

func TestStepReportProtoRoundTripKeepsSubMillisecond(t *testing.T) {
	in := report.StepReport{
		Name: "request",
		Min:  10 * time.Microsecond,
		Avg:  40 * time.Microsecond,
		Max:  900 * time.Microsecond,
		P50:  50 * time.Microsecond,
		P95:  100 * time.Microsecond,
		P99:  200 * time.Microsecond,
	}
	out := StepReportFromProto(StepReportToProto(&in))
	if out.Min != in.Min || out.Avg != in.Avg || out.Max != in.Max ||
		out.P50 != in.P50 || out.P95 != in.P95 || out.P99 != in.P99 {
		t.Fatalf("round trip lost precision:\n in: %+v\nout: %+v", in, out)
	}
}
