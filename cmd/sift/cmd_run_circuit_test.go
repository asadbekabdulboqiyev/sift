package main

import (
	"flag"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/engine"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

type sinkFunc func(engine.Sample)

func (f sinkFunc) Emit(s engine.Sample) { f(s) }

func TestCircuitSinkRecordsAndForwards(t *testing.T) {
	t.Cleanup(func() { guard.SetCircuit(nil) })
	c := guard.NewCircuit(guard.CircuitConfig{Threshold: 0.5, Window: time.Second, MinSamples: 2})
	var forwarded int
	sink := circuitSink{next: sinkFunc(func(engine.Sample) { forwarded++ }), c: c}
	sink.Emit(engine.Sample{Status: 200, LatencyNS: int64(time.Millisecond)})
	sink.Emit(engine.Sample{Status: 503, LatencyNS: int64(time.Millisecond)})
	sink.Emit(engine.Sample{Status: 0, LatencyNS: int64(time.Millisecond)}) // transport error
	if !c.Tripped() {
		t.Fatal("5xx/transport spike did not trip the circuit")
	}
	if forwarded != 3 {
		t.Fatalf("forwarded = %d, want 3", forwarded)
	}
	// A nil next sink is safe after the trip.
	circuitSink{c: c}.Emit(engine.Sample{Status: 200})
}

func TestAutoAbortRequested(t *testing.T) {
	var pct float64
	var p99 int
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.Float64Var(&pct, "auto-abort-5xx-pct", 25, "")
	fs.IntVar(&p99, "auto-abort-p99-ms", 0, "")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if autoAbortRequested(fs) {
		t.Fatal("requested without the flags")
	}
	if err := fs.Parse([]string{"--auto-abort-p99-ms", "750"}); err != nil {
		t.Fatal(err)
	}
	if !autoAbortRequested(fs) || p99 != 750 {
		t.Fatalf("requested=%v p99=%d", autoAbortRequested(fs), p99)
	}
	if autoAbortRequested(nil) {
		t.Fatal("nil flag set reported requested")
	}
}
