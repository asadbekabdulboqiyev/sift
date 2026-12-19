package guard

import (
	"errors"
	"testing"
	"time"
)

// isolate resets every process-wide guard knob after the test.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("SIFT_HOME", t.TempDir())
	SetCircuit(nil)
	ResetEmergencyStop()
	SetEnabled(false)
	t.Cleanup(func() {
		SetCircuit(nil)
		ResetEmergencyStop()
		SetEnabled(false)
	})
}

func TestCircuitTripsOnErrorRate(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{Threshold: 0.5, Window: time.Second, MinSamples: 5})
	trips := 0
	c.OnTrip(func() { trips++ })
	now := time.Now()
	for i := 0; i < 5; i++ {
		c.Record(now, 200, time.Millisecond)
	}
	if c.Tripped() {
		t.Fatal("tripped on all-success traffic")
	}
	for i := 0; i < 6; i++ {
		c.Record(now, 503, time.Millisecond)
	}
	if !c.Tripped() {
		t.Fatal("did not trip on a 5xx spike")
	}
	if trips != 1 {
		t.Fatalf("trip callbacks = %d, want 1", trips)
	}
	if c.Reason() == "" {
		t.Fatal("no reason recorded")
	}
	snap := c.Snapshot()
	if !snap.Tripped || snap.Errors == 0 || snap.ErrorRate <= 0.5 {
		t.Fatalf("snapshot = %+v", snap)
	}
	// Further records are ignored while open.
	c.Record(now, 200, time.Millisecond)
	if c.Snapshot().Samples != snap.Samples {
		t.Fatal("recorded while tripped")
	}
	c.Reset()
	if c.Tripped() || c.Reason() != "" {
		t.Fatal("reset did not close the circuit")
	}
}

func TestCircuitWindowDropsOldErrors(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{Threshold: 0.3, Window: 100 * time.Millisecond, MinSamples: 5})
	t0 := time.Now()
	// Four errors: below MinSamples, so no trip yet. Without the sliding
	// window, adding five successes would leave 4/9 = 44% > 30% and trip.
	for i := 0; i < 4; i++ {
		c.Record(t0, 500, time.Millisecond)
	}
	// One window later the old errors are outside the window: only the new
	// successes count.
	for i := 0; i < 5; i++ {
		c.Record(t0.Add(200*time.Millisecond), 200, time.Millisecond)
	}
	if c.Tripped() {
		t.Fatalf("tripped on stale errors: %+v", c.Snapshot())
	}
}

func TestCircuitLatencyTrip(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{Threshold: 1, Window: time.Second, MinSamples: 3, MaxP99: 100 * time.Millisecond})
	now := time.Now()
	c.Record(now, 200, 10*time.Millisecond)
	c.Record(now, 200, 20*time.Millisecond)
	if c.Tripped() {
		t.Fatal("tripped before MinSamples")
	}
	c.Record(now, 200, 500*time.Millisecond)
	if !c.Tripped() {
		t.Fatal("did not trip on a p99 blowup")
	}
}

func TestCircuitTransportErrorsCount(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{Threshold: 0.4, Window: time.Second, MinSamples: 5})
	now := time.Now()
	for i := 0; i < 5; i++ {
		c.Record(now, 0, time.Millisecond) // TCP reset / timeout
	}
	if !c.Tripped() {
		t.Fatal("transport errors did not trip the circuit")
	}
}

func TestEmergencyStopLatch(t *testing.T) {
	isolate(t)
	if err := DialGuard("tcp", "192.168.1.10:443"); err != nil {
		t.Fatalf("closed circuit refused a private dial: %v", err)
	}
	EmergencyStop()
	if !EmergencyLatched() || !CircuitTripped() {
		t.Fatal("emergency stop did not latch")
	}
	if err := DialGuard("tcp", "192.168.1.10:443"); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("dial after emergency stop = %v, want ErrCircuitOpen", err)
	}
	ResetEmergencyStop()
	if err := DialGuard("tcp", "192.168.1.10:443"); err != nil {
		t.Fatalf("reset did not restore dials: %v", err)
	}
}

func TestEmergencyStopTripsInstalledCircuit(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{})
	SetCircuit(c)
	cancelled := false
	c.OnTrip(func() { cancelled = true })
	EmergencyStop()
	if !c.Tripped() || !cancelled {
		t.Fatalf("installed circuit: tripped=%v cancelled=%v", c.Tripped(), cancelled)
	}
}

func TestDialGuardKeepsAirGapRule(t *testing.T) {
	isolate(t)
	if err := DialGuard("tcp", "8.8.8.8:53"); err != nil {
		t.Fatalf("air-gap off should allow: %v", err)
	}
	SetEnabled(true)
	if err := DialGuard("tcp", "8.8.8.8:53"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("air-gap on = %v, want ErrBlocked", err)
	}
	if err := DialGuard("tcp", "10.0.0.5:443"); err != nil {
		t.Fatalf("air-gap on refused private: %v", err)
	}
}

func TestTripIsIdempotent(t *testing.T) {
	isolate(t)
	c := NewCircuit(CircuitConfig{})
	calls := 0
	c.OnTrip(func() { calls++ })
	c.Trip("first")
	c.Trip("second")
	if calls != 1 {
		t.Fatalf("callbacks = %d, want 1", calls)
	}
	if c.Reason() != "first" {
		t.Fatalf("reason = %q", c.Reason())
	}
}
