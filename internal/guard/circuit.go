package guard

// circuit.go - the target circuit breaker and the emergency kill switch.
//
// During an active load or pentest run Sift is the biggest source of traffic
// the target sees. The breaker watches the target's responses and, when the
// error rate or p99 latency crosses the operator's limit inside a sliding
// window, latches open and refuses every new outbound dial. The registered
// trip callbacks cancel the run's context, so in-flight workers stop too.
//
// The latch is checked before the air-gap rule and before any address
// classification: a tripped circuit refuses even a private address.

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ErrCircuitOpen is returned for a dial refused by the breaker.
var ErrCircuitOpen = errors.New("guard: target circuit breaker is open")

// CircuitConfig tunes the breaker. Zero values select the defaults.
type CircuitConfig struct {
	// Threshold is the error-rate fraction (0.25 = 25%) that trips it.
	Threshold float64
	// Window is the sliding window the rate is measured over.
	Window time.Duration
	// MinSamples is the minimum number of responses before a trip can happen
	// (a handful of requests must not open the circuit).
	MinSamples int
	// MaxP99 trips when the windowed p99 latency exceeds it. 0 disables it.
	MaxP99 time.Duration
	// MaxSamples bounds memory; the oldest samples are dropped first.
	MaxSamples int
}

func (c CircuitConfig) withDefaults() CircuitConfig {
	if c.Threshold <= 0 || c.Threshold > 1 {
		c.Threshold = 0.25
	}
	if c.Window <= 0 {
		c.Window = 5 * time.Second
	}
	if c.MinSamples <= 0 {
		c.MinSamples = 20
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = 4096
	}
	return c
}

type sample struct {
	at      time.Time
	failed  bool
	latency time.Duration
}

// CircuitSnapshot is a read-only view for the dashboard.
type CircuitSnapshot struct {
	Tripped   bool      `json:"tripped"`
	Reason    string    `json:"reason,omitempty"`
	TrippedAt time.Time `json:"tripped_at,omitempty"`
	Samples   int       `json:"samples"`
	Errors    int       `json:"errors"`
	ErrorRate float64   `json:"error_rate"`
	P99MS     float64   `json:"p99_ms"`
}

// Circuit is the sliding-window breaker.
type Circuit struct {
	cfg     CircuitConfig
	mu      sync.Mutex
	samples []sample
	tripped atomic.Bool
	reason  atomic.Value // string
	at      atomic.Int64 // unix nanos

	tripMu   sync.Mutex
	onTrip   []func()
	tripping atomic.Bool
}

// NewCircuit returns a breaker with cfg's defaults applied.
func NewCircuit(cfg CircuitConfig) *Circuit {
	return &Circuit{cfg: cfg.withDefaults()}
}

// OnTrip registers a callback run once when the circuit opens. It must be
// fast (cancel a context, close a channel): it runs on the trip path.
func (c *Circuit) OnTrip(fn func()) {
	if fn == nil {
		return
	}
	c.tripMu.Lock()
	c.onTrip = append(c.onTrip, fn)
	c.tripMu.Unlock()
}

// Record feeds one response into the window. status 0 means a transport
// error (TCP reset, timeout) and counts as a failure; 5xx counts as a
// failure; anything else counts as a success.
func (c *Circuit) Record(now time.Time, status int, latency time.Duration) {
	if c.Tripped() {
		return
	}
	failed := status == 0 || status >= 500
	c.mu.Lock()
	c.samples = append(c.samples, sample{at: now, failed: failed, latency: latency})
	if len(c.samples) > c.cfg.MaxSamples {
		c.samples = c.samples[len(c.samples)-c.cfg.MaxSamples:]
	}
	cutoff := now.Add(-c.cfg.Window)
	drop := 0
	for drop < len(c.samples) && c.samples[drop].at.Before(cutoff) {
		drop++
	}
	c.samples = c.samples[drop:]
	window := append([]sample(nil), c.samples...)
	c.mu.Unlock()

	if len(window) < c.cfg.MinSamples {
		return
	}
	errs := 0
	lat := make([]time.Duration, 0, len(window))
	for _, s := range window {
		if s.failed {
			errs++
		}
		lat = append(lat, s.latency)
	}
	rate := float64(errs) / float64(len(window))
	if rate > c.cfg.Threshold {
		c.Trip(fmt.Sprintf("error rate %.1f%% over %d responses exceeds %.1f%%", rate*100, len(window), c.cfg.Threshold*100))
		return
	}
	if c.cfg.MaxP99 > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		p99 := lat[(len(lat)*99)/100]
		if p99 > c.cfg.MaxP99 {
			c.Trip(fmt.Sprintf("p99 latency %s exceeds %s", p99, c.cfg.MaxP99))
		}
	}
}

// Trip opens the circuit (idempotent) and runs the registered callbacks once.
func (c *Circuit) Trip(reason string) {
	if !c.tripped.CompareAndSwap(false, true) {
		return
	}
	c.reason.Store(reason)
	c.at.Store(time.Now().UnixNano())
	if !c.tripping.CompareAndSwap(false, true) {
		return
	}
	c.tripMu.Lock()
	callbacks := append([]func(){}, c.onTrip...)
	c.tripMu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

// Tripped reports whether the circuit is open.
func (c *Circuit) Tripped() bool { return c != nil && c.tripped.Load() }

// Reason returns why it opened ("" when closed).
func (c *Circuit) Reason() string {
	if c == nil {
		return ""
	}
	if v, ok := c.reason.Load().(string); ok {
		return v
	}
	return ""
}

// Reset closes the circuit (an operator decision, after investigating).
func (c *Circuit) Reset() {
	c.tripped.Store(false)
	c.tripping.Store(false)
	c.reason.Store("")
	c.at.Store(0)
	c.mu.Lock()
	c.samples = nil
	c.mu.Unlock()
}

// Snapshot renders the current state.
func (c *Circuit) Snapshot() CircuitSnapshot {
	if c == nil {
		return CircuitSnapshot{}
	}
	out := CircuitSnapshot{Tripped: c.tripped.Load(), Reason: c.Reason()}
	if ns := c.at.Load(); ns > 0 {
		out.TrippedAt = time.Unix(0, ns).UTC()
	}
	c.mu.Lock()
	out.Samples = len(c.samples)
	for _, s := range c.samples {
		if s.failed {
			out.Errors++
		}
	}
	if out.Samples > 0 {
		out.ErrorRate = float64(out.Errors) / float64(out.Samples)
		lat := make([]time.Duration, 0, out.Samples)
		for _, s := range c.samples {
			lat = append(lat, s.latency)
		}
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		out.P99MS = float64(lat[(len(lat)*99)/100].Microseconds()) / 1000
	}
	c.mu.Unlock()
	return out
}

// --- process-wide latch ---

var (
	activeCircuit atomic.Pointer[Circuit]
	emergency     atomic.Bool
)

// SetCircuit installs the breaker the dial guard consults. Passing nil
// removes it (tests).
func SetCircuit(c *Circuit) { activeCircuit.Store(c) }

// CurrentCircuit returns the installed breaker, if any.
func CurrentCircuit() *Circuit {
	if p := activeCircuit.Load(); p != nil {
		return p
	}
	return nil
}

// CircuitTripped reports whether any breaker (or the emergency latch) is open.
func CircuitTripped() bool {
	if emergency.Load() {
		return true
	}
	if c := CurrentCircuit(); c != nil {
		return c.Tripped()
	}
	return false
}

// EmergencyStop latches the kill switch and trips the installed circuit, whose
// callbacks cancel the active run. The latch survives until ResetEmergencyStop.
// When a shared latch backend is installed the stop is also published to the
// other replicas (see latch.go); the local refusal is immediate either way.
func EmergencyStop() {
	changed := setLatch(true, "emergency stop")
	if c := CurrentCircuit(); c != nil {
		c.Trip("emergency stop")
	}
	if changed {
		publishLatch(true, EmergencyReason())
		notifyEmergency(true, EmergencyReason())
	}
}

// ResetEmergencyStop clears the latch (an operator decision).
func ResetEmergencyStop() {
	if !setLatch(false, "") {
		return
	}
	publishLatch(false, "")
	notifyEmergency(false, "")
}

// EmergencyLatched reports the latch state.
func EmergencyLatched() bool { return emergency.Load() }

// DialGuard is the hook installed into the authorization layer: it refuses a
// dial when the circuit is open, then applies the air-gap rule when enabled.
// It has no side effects beyond the audit record of a refusal.
func DialGuard(network, address string) error {
	if CircuitTripped() {
		reason := "emergency stop"
		if c := CurrentCircuit(); c != nil && c.Tripped() {
			reason = c.Reason()
		}
		_ = Record(network, address, "circuit open: "+reason)
		return fmt.Errorf("%w: %s", ErrCircuitOpen, reason)
	}
	if !Enabled() {
		return nil
	}
	return CheckAddr(network, address)
}
