package alerting

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingNotifier is a test Notifier that can fail or block on demand.
type recordingNotifier struct {
	name    string
	fail    error
	started chan struct{}
	release chan struct{}
	once    sync.Once

	mu     sync.Mutex
	events []Event
}

func (r *recordingNotifier) Name() string {
	if r.name == "" {
		return "recording"
	}
	return r.name
}

func (r *recordingNotifier) Notify(ctx context.Context, e Event) error {
	if r.started != nil {
		r.once.Do(func() { close(r.started) })
	}
	if r.release != nil {
		select {
		case <-r.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	return r.fail
}

func (r *recordingNotifier) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func TestDispatcherDeliversToEveryNotifier(t *testing.T) {
	first := &recordingNotifier{name: "first"}
	second := &recordingNotifier{name: "second"}
	d := NewDispatcher(8, first, second)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)

	for i := 0; i < 3; i++ {
		if !d.Enqueue(Event{Kind: KindDrift, Title: "drift"}) {
			t.Fatal("Enqueue unexpectedly dropped an event")
		}
	}
	cancel()
	d.Wait()

	if got := first.count(); got != 3 {
		t.Fatalf("first notifier received %d events, want 3", got)
	}
	if got := second.count(); got != 3 {
		t.Fatalf("second notifier received %d events, want 3", got)
	}
	s := d.Stats()
	if s.Enqueued != 3 || s.Delivered != 6 || s.Failed != 0 || s.Dropped != 0 {
		t.Fatalf("Stats() = %+v, want 3 enqueued / 6 delivered", s)
	}
}

func TestDispatcherDropsInsteadOfBlockingWhenFull(t *testing.T) {
	// Workers are not started yet, so the queue stays full: Enqueue must
	// return immediately rather than wait for a consumer.
	d := NewDispatcher(1, &recordingNotifier{name: "slow"})
	if !d.Enqueue(Event{Title: "first"}) {
		t.Fatal("first Enqueue should succeed")
	}
	if d.Enqueue(Event{Title: "second"}) {
		t.Fatal("Enqueue on a full queue must return false")
	}

	s := d.Stats()
	if s.Enqueued != 1 || s.Dropped != 1 {
		t.Fatalf("Stats() = %+v, want 1 enqueued / 1 dropped", s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	cancel()
	d.Wait()
	if got := d.Stats().Delivered; got != 1 {
		t.Fatalf("Delivered = %d, want 1", got)
	}
}

func TestDispatcherFailureDoesNotStopOtherNotifiers(t *testing.T) {
	failing := &recordingNotifier{name: "failing", fail: errors.New("boom")}
	good := &recordingNotifier{name: "good"}
	d := NewDispatcher(4, failing, good)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	if !d.Enqueue(Event{Kind: KindQuorum, Title: "approval"}) {
		t.Fatal("Enqueue unexpectedly dropped an event")
	}
	cancel()
	d.Wait()

	if got := good.count(); got != 1 {
		t.Fatalf("healthy notifier received %d events, want 1", got)
	}
	s := d.Stats()
	if s.Failed != 1 || s.Delivered != 1 {
		t.Fatalf("Stats() = %+v, want 1 failed / 1 delivered", s)
	}
}

func TestDispatcherStartCancelWaitTerminates(t *testing.T) {
	blocked := &recordingNotifier{
		name:    "slow",
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	d := NewDispatcher(2, blocked)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	d.Enqueue(Event{Title: "pending"})
	select {
	case <-blocked.started:
	case <-time.After(3 * time.Second):
		t.Fatal("notifier did not start")
	}
	close(blocked.release)
	cancel()

	done := make(chan struct{})
	go func() { d.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Wait did not return after cancellation")
	}
	if got := blocked.count(); got != 1 {
		t.Fatalf("queued event was not delivered after cancel: got %d", got)
	}
}

func TestDispatcherStatsAreRaceSafe(t *testing.T) {
	rec := &recordingNotifier{name: "recorder"}
	d := NewDispatcher(1024, rec)
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)

	const producers, perProducer = 8, 25
	var wg sync.WaitGroup
	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perProducer; j++ {
				d.Enqueue(Event{Kind: KindCircuit, Title: "open"})
				_ = d.Stats()
			}
		}()
	}
	wg.Wait()
	cancel()
	d.Wait()

	s := d.Stats()
	if s.Enqueued != producers*perProducer {
		t.Fatalf("Enqueued = %d, want %d", s.Enqueued, producers*perProducer)
	}
	if s.Delivered+s.Failed+s.Dropped != s.Enqueued {
		t.Fatalf("counters do not reconcile: %+v", s)
	}
	if got := rec.count(); got != producers*perProducer {
		t.Fatalf("recorder received %d events, want %d", got, producers*perProducer)
	}
}

func TestDispatcherWithNoNotifiersStillCounts(t *testing.T) {
	d := NewDispatcher(0) // default queue
	if !d.Enqueue(Event{Kind: KindDrift}) {
		t.Fatal("Enqueue should succeed with no notifiers")
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	cancel()
	d.Wait()
	if got := d.Stats().Enqueued; got != 1 {
		t.Fatalf("Enqueued = %d, want 1", got)
	}
}

func TestPackageLevelHelpers(t *testing.T) {
	Configure(nil)
	if Enqueue(Event{Title: "unconfigured"}) {
		t.Fatal("Enqueue on a nil Default must return false")
	}
	rec := &recordingNotifier{name: "default"}
	d := NewDispatcher(4, rec)
	Configure(d)
	defer Configure(nil)

	if !Enqueue(Event{Title: "configured"}) {
		t.Fatal("Enqueue on a configured Default must return true")
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	cancel()
	d.Wait()
	if got := rec.count(); got != 1 {
		t.Fatalf("default dispatcher delivered %d events, want 1", got)
	}
}

func TestSanitizeHeader(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "critical: drift", "critical: drift"},
		{"crlf", "ok\r\nBcc: evil@example.com", "okBcc: evil@example.com"},
		{"lf", "a\nb", "ab"},
		{"cr", "a\rb", "ab"},
		{"controls", "a\x00b\x07c\x7fd", "abcd"},
		{"utf8", "zamonaviy", "zamonaviy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeHeader(tc.in)
			if got != tc.want {
				t.Fatalf("sanitizeHeader(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.ContainsAny(got, "\r\n\x00") {
				t.Fatalf("sanitizeHeader(%q) left a control character: %q", tc.in, got)
			}
		})
	}
}
