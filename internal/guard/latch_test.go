package guard

// latch_test.go - the distributed emergency latch: local publishes, remote
// applies, circuit interaction, observer notifications and the no-echo rule.

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeLatch is an in-memory shared latch. saves receives every write so the
// test can assert propagation deterministically.
type fakeLatch struct {
	mu      sync.Mutex
	stopped bool
	reason  string
	saves   chan latchWrite
}

func newFakeLatch() *fakeLatch { return &fakeLatch{saves: make(chan latchWrite, 16)} }

func (f *fakeLatch) LoadLatch(context.Context) (bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopped, f.reason, nil
}

func (f *fakeLatch) SaveLatch(_ context.Context, stopped bool, reason string) error {
	f.mu.Lock()
	f.stopped, f.reason = stopped, reason
	f.mu.Unlock()
	f.saves <- latchWrite{stopped: stopped, reason: reason}
	return nil
}

func (f *fakeLatch) set(stopped bool, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped, f.reason = stopped, reason
}

// resetLatchState gives each test a clean process latch and restores it after.
func resetLatchState(t *testing.T) {
	t.Helper()
	SetLatchBackend(nil)
	SetEmergencyObserver(nil)
	SetCircuit(nil)
	ResetEmergencyStop()
	for {
		select {
		case <-latchPublish:
			continue
		default:
		}
		break
	}
	t.Cleanup(func() {
		SetLatchBackend(nil)
		SetEmergencyObserver(nil)
		SetCircuit(nil)
		ResetEmergencyStop()
	})
}

func waitLatchWrite(t *testing.T, f *fakeLatch) latchWrite {
	t.Helper()
	select {
	case w := <-f.saves:
		return w
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a shared-latch write")
		return latchWrite{}
	}
}

func TestEmergencyLatchPublishesLocalTransitions(t *testing.T) {
	resetLatchState(t)
	fake := newFakeLatch()
	SetLatchBackend(fake)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunLatchSync(ctx, time.Hour) }()
	defer func() { cancel(); <-done }()

	EmergencyStop()
	if w := waitLatchWrite(t, fake); !w.stopped || w.reason != "emergency stop" {
		t.Fatalf("stop published %+v, want stopped with reason", w)
	}
	if !EmergencyLatched() || EmergencyReason() != "emergency stop" {
		t.Fatalf("latch = %v reason %q", EmergencyLatched(), EmergencyReason())
	}

	ResetEmergencyStop()
	if w := waitLatchWrite(t, fake); w.stopped {
		t.Fatalf("reset published %+v, want cleared", w)
	}
	if EmergencyLatched() || EmergencyReason() != "" {
		t.Fatalf("latch after reset = %v reason %q", EmergencyLatched(), EmergencyReason())
	}

	// A repeated stop while already latched must not publish again.
	EmergencyStop()
	EmergencyStop()
	_ = waitLatchWrite(t, fake)
	select {
	case w := <-fake.saves:
		t.Fatalf("duplicate stop published %+v", w)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSyncLatchAppliesRemoteStateWithoutEcho(t *testing.T) {
	resetLatchState(t)
	fake := newFakeLatch()
	fake.set(true, "operator on replica A")
	SetLatchBackend(fake)

	var mu sync.Mutex
	var events []bool
	SetEmergencyObserver(func(stopped bool, _ string) {
		mu.Lock()
		events = append(events, stopped)
		mu.Unlock()
	})

	changed, err := SyncLatchOnce(context.Background())
	if err != nil || !changed {
		t.Fatalf("first sync = changed %v, err %v", changed, err)
	}
	if !EmergencyLatched() || EmergencyReason() != "operator on replica A" {
		t.Fatalf("latch = %v reason %q", EmergencyLatched(), EmergencyReason())
	}
	// Idempotent: the same remote state is not a change.
	if changed, _ := SyncLatchOnce(context.Background()); changed {
		t.Fatal("second sync reported a change")
	}
	// No echo: applying remote state never writes back.
	select {
	case w := <-fake.saves:
		t.Fatalf("remote state echoed back: %+v", w)
	default:
	}

	fake.set(false, "")
	if changed, _ := SyncLatchOnce(context.Background()); !changed || EmergencyLatched() {
		t.Fatalf("remote reset = changed %v latched %v", changed, EmergencyLatched())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || !events[0] || events[1] {
		t.Fatalf("observer events = %v, want [true false]", events)
	}
}

func TestSyncLatchTripsAndResetsCircuit(t *testing.T) {
	resetLatchState(t)
	c := NewCircuit(CircuitConfig{})
	SetCircuit(c)
	fake := newFakeLatch()
	SetLatchBackend(fake)

	fake.set(true, "replica A stop")
	if _, err := SyncLatchOnce(context.Background()); err != nil {
		t.Fatalf("sync stop: %v", err)
	}
	if !c.Tripped() {
		t.Fatal("remote stop did not trip the circuit")
	}
	fake.set(false, "")
	if _, err := SyncLatchOnce(context.Background()); err != nil {
		t.Fatalf("sync reset: %v", err)
	}
	if c.Tripped() {
		t.Fatal("remote reset did not clear the circuit")
	}
}

func TestLatchWithoutBackendIsNoop(t *testing.T) {
	resetLatchState(t)
	if changed, err := SyncLatchOnce(context.Background()); changed || err != nil {
		t.Fatalf("sync without backend = %v, %v", changed, err)
	}
	// RunLatchSync must return immediately when nothing is installed.
	done := make(chan struct{})
	go func() { defer close(done); RunLatchSync(context.Background(), time.Millisecond) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLatchSync blocked without a backend")
	}
}
