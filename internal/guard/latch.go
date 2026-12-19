package guard

// latch.go - the distributed emergency latch.
//
// The emergency latch is a process-wide atomic bool: DialGuard reads it on
// every dial, so a stop is effective on the hot path with no lock. In an HA
// deployment several sift-dashboard / sift-master replicas share one target
// fleet, and an operator stopping traffic on replica A must stop it on B too.
//
// LatchBackend persists the latch in shared storage (PostgreSQL for the
// enterprise layout). Local operator actions are published best-effort, and a
// poller pulls the shared state and applies it locally. The hot path is
// unchanged: it only ever reads the atomic.
//
// Transitions are serialized so a local stop racing with a poll cannot
// double-notify or drop an event, and a state pulled from the backend is
// applied without being published back (no echo loop).

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// LatchBackend is the shared-storage view of the emergency latch. It is
// implemented by the deployment (see internal/latchsync) so this package
// stays free of storage dependencies.
type LatchBackend interface {
	// LoadLatch returns the shared latch state.
	LoadLatch(ctx context.Context) (stopped bool, reason string, err error)
	// SaveLatch writes the shared latch state.
	SaveLatch(ctx context.Context, stopped bool, reason string) error
}

// latchBackendBox boxes the interface so atomic.Pointer can hold it.
type latchBackendBox struct{ b LatchBackend }

var latchBackend atomic.Pointer[latchBackendBox]

// SetLatchBackend installs (or, with nil, removes) the shared latch backend.
// Installing a backend does not start the poller; call RunLatchSync for that.
func SetLatchBackend(b LatchBackend) {
	if b == nil {
		latchBackend.Store(nil)
		return
	}
	latchBackend.Store(&latchBackendBox{b: b})
}

func currentLatchBackend() LatchBackend {
	if p := latchBackend.Load(); p != nil {
		return p.b
	}
	return nil
}

// LatchSyncEnabled reports whether a shared latch backend is installed.
func LatchSyncEnabled() bool { return currentLatchBackend() != nil }

// emergencyReason carries the human reason of the current latch.
var emergencyReason atomic.Value // string

func setEmergencyReason(reason string) { emergencyReason.Store(reason) }

// EmergencyReason returns why the latch is set ("" when cleared).
func EmergencyReason() string {
	if v, ok := emergencyReason.Load().(string); ok {
		return v
	}
	return ""
}

// emergencyObserverBox boxes the alerting hook.
type emergencyObserverBox struct {
	fn func(stopped bool, reason string)
}

var emergencyObserver atomic.Pointer[emergencyObserverBox]

// SetEmergencyObserver installs a hook run on every latch transition
// (local or pulled from the shared backend). It must be fast and must not
// block: it runs on the operator path. nil removes it.
func SetEmergencyObserver(fn func(stopped bool, reason string)) {
	if fn == nil {
		emergencyObserver.Store(nil)
		return
	}
	emergencyObserver.Store(&emergencyObserverBox{fn: fn})
}

func notifyEmergency(stopped bool, reason string) {
	if p := emergencyObserver.Load(); p != nil && p.fn != nil {
		p.fn(stopped, reason)
	}
}

// latchMu serializes latch transitions (operator actions and backend polls).
// The hot-path read stays lock-free.
var latchMu sync.Mutex

// setLatch moves the latch to the requested state and reports whether it
// changed. reason is only kept while latched.
func setLatch(stopped bool, reason string) bool {
	latchMu.Lock()
	defer latchMu.Unlock()
	if stopped {
		if emergency.Load() {
			return false
		}
		emergency.Store(true)
		if reason == "" {
			reason = "emergency stop"
		}
		setEmergencyReason(reason)
		return true
	}
	if !emergency.Load() {
		return false
	}
	emergency.Store(false)
	setEmergencyReason("")
	return true
}

// latchWrite is one pending publish to the shared backend.
type latchWrite struct {
	stopped bool
	reason  string
}

// latchPublish is a single-slot coalescing queue: under an operator flapping
// the stop, only the newest state is written, and a slow database can never
// block the kill switch.
var latchPublish = make(chan latchWrite, 1)

// publishLatch queues the state for the backend writer, coalescing.
func publishLatch(stopped bool, reason string) {
	if currentLatchBackend() == nil {
		return
	}
	w := latchWrite{stopped: stopped, reason: reason}
	select {
	case latchPublish <- w:
		return
	default:
	}
	select {
	case <-latchPublish:
	default:
	}
	select {
	case latchPublish <- w:
	default:
	}
}

// applyRemoteLatch applies a state pulled from the backend without echoing it
// back. It reports whether the local state changed.
func applyRemoteLatch(stopped bool, reason string) bool {
	changed := setLatch(stopped, reason)
	if !changed {
		return false
	}
	if stopped {
		if c := CurrentCircuit(); c != nil {
			c.Trip("remote emergency stop: " + EmergencyReason())
		}
		notifyEmergency(true, EmergencyReason())
		return true
	}
	// A shared reset is an operator decision from another replica: clear the
	// breaker as the local reset does, so traffic can resume everywhere.
	if c := CurrentCircuit(); c != nil {
		c.Reset()
	}
	notifyEmergency(false, "")
	return true
}

// SyncLatchOnce pulls the shared latch state and applies it locally. It is
// exported for tests and for one-shot reconciliation at startup.
func SyncLatchOnce(ctx context.Context) (bool, error) {
	backend := currentLatchBackend()
	if backend == nil {
		return false, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stopped, reason, err := backend.LoadLatch(lctx)
	if err != nil {
		return false, err
	}
	return applyRemoteLatch(stopped, reason), nil
}

// RunLatchSync runs the backend writer and the poller until ctx is done.
// interval <= 0 defaults to one second. It is a no-op without a backend.
func RunLatchSync(ctx context.Context, interval time.Duration) {
	backend := currentLatchBackend()
	if backend == nil {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}

	// Writer: drains the coalescing queue, never blocks the kill switch.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case w := <-latchPublish:
				wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				err := backend.SaveLatch(wctx, w.stopped, w.reason)
				cancel()
				if err != nil && ctx.Err() == nil {
					log.Printf("guard: publish emergency latch: %v", err)
				}
			}
		}
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, err := SyncLatchOnce(ctx)
			// Log an error once per distinct message: a database outage must
			// not turn into one log line per poll.
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if msg != lastErr {
				if msg != "" {
					log.Printf("guard: sync emergency latch: %v", err)
				} else {
					log.Printf("guard: emergency latch sync recovered")
				}
				lastErr = msg
			}
		}
	}
}
