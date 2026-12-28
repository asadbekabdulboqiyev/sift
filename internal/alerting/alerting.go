// Package alerting delivers signed enterprise alerts over air-gapped
// transports using only the Go standard library. There are no SaaS SDKs, no
// cloud agents and no external modules: an air-gapped host can send an alert
// to its own SMTP relay or to an HMAC-signed HTTP webhook on the local
// network.
//
// Event is the wire-neutral alert. Notifier is the delivery contract, and
// Dispatcher is the non-blocking fan-out queue: Enqueue never waits for the
// network, while Start runs one delivery goroutine per notifier per event so
// a slow receiver cannot hold up another. Each delivery is bounded by a
// 10-second context timeout.
//
// Packages that cannot import this one (to avoid an import cycle) can wire
// themselves through the package-level Configure and Enqueue helpers:
//
//	alerting.Configure(d)          // once, during startup
//	alerting.Enqueue(alerting.Event{Kind: alerting.KindDrift, ...})
//
// A nil Default makes the package-level Enqueue a safe no-op returning false.
package alerting

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultQueueSize bounds the ingress channel when NewDispatcher is given
	// a non-positive queue size.
	defaultQueueSize = 256
	// deliveryTimeout bounds one Notifier.Notify call.
	deliveryTimeout = 10 * time.Second
	// defaultNotifierTimeout bounds one SMTP session or webhook POST when the
	// notifier config leaves Timeout unset.
	defaultNotifierTimeout = 10 * time.Second
)

// Sentinel errors. Constructors wrap ErrInvalidConfig so callers can classify
// configuration failures without matching message text.
var (
	// ErrInvalidConfig is wrapped by notifier constructors when their
	// configuration is missing or malformed.
	ErrInvalidConfig = errors.New("alerting: invalid configuration")
)

// Alert kinds carried in Event.Kind and in the X-Sift-Event webhook header.
const (
	KindDrift   = "drift"
	KindCircuit = "circuit"
	KindQuorum  = "quorum"
	KindShield  = "shield"
)

// Alert severities carried in Event.Severity.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Event is one alert. Fields is an optional set of extra key/value pairs;
// notifiers sanitize every value before placing it in a header or a body
// line.
type Event struct {
	// Kind is one of the Kind* constants.
	Kind string `json:"kind"`
	// Severity is one of the Severity* constants.
	Severity string `json:"severity"`
	// Title is the short alert headline used in the SMTP subject.
	Title string `json:"title"`
	// Message is the full alert text.
	Message string `json:"message"`
	// At is the event timestamp, encoded as RFC 3339 in JSON.
	At time.Time `json:"at"`
	// Fields holds optional extra key/value pairs, rendered in sorted order.
	Fields map[string]string `json:"fields,omitempty"`
}

// Notifier delivers one event. Name identifies the transport in diagnostics
// and is expected to be stable (the built-in notifiers return "smtp" and
// "webhook").
type Notifier interface {
	Name() string
	Notify(ctx context.Context, e Event) error
}

// DispatcherStats is a race-safe snapshot of the dispatcher counters.
type DispatcherStats struct {
	// Enqueued counts events accepted by Enqueue.
	Enqueued int64
	// Delivered counts successful Notify calls.
	Delivered int64
	// Failed counts Notify calls that returned an error.
	Failed int64
	// Dropped counts Enqueue calls rejected by a full queue.
	Dropped int64
}

// Dispatcher fans events out to a set of notifiers. Enqueue is non-blocking;
// a full ingress queue counts as a drop rather than slowing the producer.
// Start must be called once before deliveries begin, and Wait drains queued
// events after the Start context has been cancelled. A Dispatcher is safe for
// concurrent use.
type Dispatcher struct {
	ch chan Event

	mu        sync.Mutex
	notifiers []Notifier
	started   bool
	startOnce sync.Once

	wg        sync.WaitGroup // ingress workers
	deliverWG sync.WaitGroup // in-flight Notify calls

	enqueued  atomic.Int64
	delivered atomic.Int64
	failed    atomic.Int64
	dropped   atomic.Int64
}

// NewDispatcher builds a Dispatcher with an ingress queue of queue events.
// A non-positive queue selects the default of 256. An empty notifier set is
// valid: Enqueue still counts events, which are then consumed and discarded.
func NewDispatcher(queue int, notifiers ...Notifier) *Dispatcher {
	if queue <= 0 {
		queue = defaultQueueSize
	}
	ns := make([]Notifier, 0, len(notifiers))
	for _, n := range notifiers {
		if n != nil {
			ns = append(ns, n)
		}
	}
	return &Dispatcher{ch: make(chan Event, queue), notifiers: ns}
}

// Enqueue places e on the ingress queue without blocking. It returns false
// and increments Dropped when the queue is full or d is nil; it never waits
// for a notifier or for free queue space.
func (d *Dispatcher) Enqueue(e Event) bool {
	if d == nil {
		return false
	}
	select {
	case d.ch <- e:
		d.enqueued.Add(1)
		return true
	default:
		d.dropped.Add(1)
		return false
	}
}

// Start launches the delivery workers. It is idempotent: later calls with a
// different context are ignored. Cancelling ctx stops intake gracefully;
// events already queued are still delivered with a fresh 10-second timeout.
// Notify implementations must honour that context.
func (d *Dispatcher) Start(ctx context.Context) {
	if d == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.startOnce.Do(func() {
		d.mu.Lock()
		ns := append([]Notifier(nil), d.notifiers...)
		d.wg.Add(1)
		d.started = true
		d.mu.Unlock()
		go d.worker(ctx, ns)
	})
}

// worker consumes the ingress queue. On cancellation it drains whatever is
// already queued before exiting.
func (d *Dispatcher) worker(ctx context.Context, ns []Notifier) {
	defer d.wg.Done()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case e := <-d.ch:
					d.deliver(ctx, e, ns)
				default:
					return
				}
			}
		case e := <-d.ch:
			d.deliver(ctx, e, ns)
		}
	}
}

// deliver fans one event out to every notifier in its own goroutine, so a
// slow or stalled notifier cannot delay the others.
func (d *Dispatcher) deliver(ctx context.Context, e Event, ns []Notifier) {
	for _, n := range ns {
		d.deliverWG.Add(1)
		go func(n Notifier) {
			defer d.deliverWG.Done()
			// WithoutCancel keeps the value context but detaches the shutdown
			// signal: queued events must be delivered after cancellation.
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deliveryTimeout)
			defer cancel()
			if err := n.Notify(dctx, e); err != nil {
				d.failed.Add(1)
				return
			}
			d.delivered.Add(1)
		}(n)
	}
}

// Wait blocks until all workers and their in-flight deliveries have finished.
// It returns immediately if Start was never called. Call it after cancelling
// the Start context and after the producer has stopped enqueuing.
func (d *Dispatcher) Wait() {
	if d == nil {
		return
	}
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if !started {
		return
	}
	d.wg.Wait() // all Add calls to deliverWG happen before a worker exits
	d.deliverWG.Wait()
}

// Stats returns an atomic snapshot of the counters.
func (d *Dispatcher) Stats() DispatcherStats {
	if d == nil {
		return DispatcherStats{}
	}
	return DispatcherStats{
		Enqueued:  d.enqueued.Load(),
		Delivered: d.delivered.Load(),
		Failed:    d.failed.Load(),
		Dropped:   d.dropped.Load(),
	}
}

// Default is the process-wide dispatcher used by the package-level Enqueue
// helper. Prefer Configure and Enqueue over writing it directly; those
// helpers guard access with an internal mutex.
var Default *Dispatcher

var defaultMu sync.RWMutex

// Configure installs d as the package-level Default. Passing nil disables
// package-level Enqueue (it then returns false). Call this once at startup,
// before concurrent use of Enqueue.
func Configure(d *Dispatcher) {
	defaultMu.Lock()
	Default = d
	defaultMu.Unlock()
}

// Enqueue adds e to Default. It returns false when no dispatcher has been
// configured or when the configured dispatcher's queue is full.
func Enqueue(e Event) bool {
	defaultMu.RLock()
	d := Default
	defaultMu.RUnlock()
	if d == nil {
		return false
	}
	return d.Enqueue(e)
}

// sanitizeHeader removes CR, LF and NUL from a value so an event field can
// never terminate a header line, start a new one, or inject a second message.
// Other C0 controls and DEL are dropped as well. All notifiers use it for
// every externally supplied header value.
func sanitizeHeader(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 || c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
