package guard

// latch_chaos_test.go - the distributed emergency stop under an HA backend
// outage, cross-replica propagation under read load, flapping convergence and
// clean goroutine shutdown.

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

// chaosLatch is a shared latch whose backend can fail, block and record.
type chaosLatch struct {
	mu       sync.Mutex
	stopped  bool
	reason   string
	failLoad bool
	failSave bool
	saves    int
	block    chan struct{} // when non-nil, SaveLatch waits for it
}

func (c *chaosLatch) LoadLatch(context.Context) (bool, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failLoad {
		return false, "", errors.New("postgres: connection reset by peer")
	}
	return c.stopped, c.reason, nil
}

func (c *chaosLatch) SaveLatch(_ context.Context, stopped bool, reason string) error {
	c.mu.Lock()
	block := c.block
	c.mu.Unlock()
	if block != nil {
		<-block
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failSave {
		return errors.New("postgres: connection reset by peer")
	}
	c.stopped, c.reason = stopped, reason
	c.saves++
	return nil
}

func (c *chaosLatch) set(stopped bool, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped, c.reason = stopped, reason
}

func (c *chaosLatch) state() (bool, string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped, c.reason, c.saves
}

func (c *chaosLatch) setFail(load, save bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failLoad, c.failSave = load, save
}

// TestLatchBackendOutageNeverDisarmsKillSwitch: a dead shared backend must not
// weaken the local kill switch.
func TestLatchBackendOutageNeverDisarmsKillSwitch(t *testing.T) {
	resetLatchState(t)
	backend := &chaosLatch{failLoad: true, failSave: true}
	SetLatchBackend(backend)

	EmergencyStop()
	if !EmergencyLatched() {
		t.Fatal("local emergency stop did not latch during a backend outage")
	}
	if err := DialGuard("tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("the dial guard allowed traffic while the latch was set")
	}
	if _, err := SyncLatchOnce(context.Background()); err == nil {
		t.Fatal("SyncLatchOnce hid the backend error")
	}
	if !EmergencyLatched() {
		t.Fatal("a failed sync cleared the kill switch")
	}

	// Backend recovers and confirms the stop: state propagates without an echo.
	backend.setFail(false, false)
	backend.set(true, "replica A stopped")
	changed, err := SyncLatchOnce(context.Background())
	if err != nil {
		t.Fatalf("sync after recovery: %v", err)
	}
	_ = changed
	if !EmergencyLatched() {
		t.Fatal("latch cleared after a backend confirming the stop")
	}
	if _, _, saves := backend.state(); saves != 0 {
		t.Fatalf("the applied remote state was echoed back %d times", saves)
	}

	// A shared reset from another replica clears it.
	backend.set(false, "")
	if _, err := SyncLatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if EmergencyLatched() {
		t.Fatal("shared reset did not clear the latch")
	}
}

// TestLatchMultiReplicaPropagationUnderLoad polls the shared latch while many
// readers hammer the hot path, and requires clean shutdown.
func TestLatchMultiReplicaPropagationUnderLoad(t *testing.T) {
	resetLatchState(t)
	before := goroutines()
	backend := &chaosLatch{}
	SetLatchBackend(backend)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunLatchSync(ctx, 5*time.Millisecond); close(done) }()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = EmergencyLatched()
					_ = DialGuard("tcp", "127.0.0.1:443")
				}
			}
		}()
	}

	// Replica B stops traffic.
	backend.set(true, "replica B emergency stop")
	waitFor(t, 2*time.Second, EmergencyLatched)
	if err := DialGuard("tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("remote stop did not refuse dials")
	}

	// Replica B resets.
	backend.set(false, "")
	waitFor(t, 2*time.Second, func() bool { return !EmergencyLatched() })

	close(stop)
	wg.Wait()
	cancel()
	<-done
	waitGoroutines(t, before+2)
}

// TestLatchFlapConvergesWithCoalescedWrites blocks the backend writer, flaps
// the latch, and proves only the newest state is persisted once it unblocks.
func TestLatchFlapConvergesWithCoalescedWrites(t *testing.T) {
	resetLatchState(t)
	gate := make(chan struct{})
	backend := &chaosLatch{block: gate}
	SetLatchBackend(backend)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunLatchSync(ctx, time.Hour); close(done) }() // poller idle
	time.Sleep(10 * time.Millisecond)                         // let the writer block

	for i := 0; i < 100; i++ {
		EmergencyStop()
		ResetEmergencyStop()
	}
	close(gate)
	waitFor(t, 2*time.Second, func() bool {
		stopped, _, saves := backend.state()
		return saves > 0 && !stopped
	})
	if stopped, _, saves := backend.state(); stopped || saves > 3 {
		t.Fatalf("final backend state stopped=%v saves=%d, want false and <=3 coalesced writes", stopped, saves)
	}
	cancel()
	<-done
}

// goroutines is runtime.NumGoroutine, named for readability.
func goroutines() int { return runtime.NumGoroutine() }

// waitGoroutines polls until the count is back to want (or fails).
func waitGoroutines(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: %d > %d", runtime.NumGoroutine(), want)
}

// waitFor polls cond until it holds or the deadline expires.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}
