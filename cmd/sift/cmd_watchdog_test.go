package main

// cmd_watchdog_test.go - the supervisor loop with a fake child and real
// webhook/flush side effects.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/support"
)

// fakeChild is a scripted process: Start resets the alive counter.
type fakeChild struct {
	name   string
	script []bool // Alive answers, consumed in order; the last one repeats
	calls  int
	starts int
	stops  int
}

func (f *fakeChild) Name() string { return f.name }
func (f *fakeChild) Start() error { f.starts++; f.calls = 0; return nil }
func (f *fakeChild) Stop() error  { f.stops++; return nil }
func (f *fakeChild) Alive() bool {
	idx := f.calls
	if idx >= len(f.script) {
		idx = len(f.script) - 1
	}
	f.calls++
	return f.script[idx]
}

func fastPolicy() support.Policy {
	return support.Policy{MinBackoff: time.Millisecond, MaxBackoff: 4 * time.Millisecond, MaxRestarts: 3, HeartbeatTimeout: time.Minute}
}

func TestWatchdogLoopRestarts(t *testing.T) {
	sup := support.NewSupervisor(fastPolicy(), time.Now)
	child := &fakeChild{name: "dashboard", script: []bool{false}}
	var events []support.RecoveryEvent
	var mu sync.Mutex

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	err := watchdogLoop(ctx, sup, child, nil, func(ev support.RecoveryEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}, time.Millisecond, false)
	// A permanently dead child may exhaust its budget inside the window;
	// the restart itself is what this test asserts.
	if err != nil && !strings.Contains(err.Error(), "restart budget") {
		t.Fatalf("loop: %v", err)
	}
	if child.starts < 2 {
		t.Fatalf("starts = %d, want a restart", child.starts)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[0].Action != "restart" {
		t.Fatalf("events = %+v", events)
	}
}

func TestWatchdogLoopGivesUp(t *testing.T) {
	sup := support.NewSupervisor(fastPolicy(), time.Now)
	child := &fakeChild{name: "worker", script: []bool{false}}
	err := watchdogLoop(context.Background(), sup, child, nil, func(support.RecoveryEvent) {}, time.Millisecond, false)
	if err == nil || !strings.Contains(err.Error(), "restart budget") {
		t.Fatalf("err = %v", err)
	}
	if child.stops < 2 {
		t.Fatalf("stops = %d", child.stops)
	}
}

func TestWatchdogLoopFlushesBeforeRestart(t *testing.T) {
	sup := support.NewSupervisor(fastPolicy(), time.Now)
	flushed := 0
	sup.SetFlushHook(func(string) error { flushed++; return nil })
	child := &fakeChild{name: "master", script: []bool{false}}
	if err := watchdogLoop(context.Background(), sup, child, nil, func(support.RecoveryEvent) {}, time.Millisecond, true); err != nil {
		t.Fatal(err)
	}
	if flushed != 1 {
		t.Fatalf("flushed %d times, want 1 before the restart", flushed)
	}
	if child.starts != 2 {
		t.Fatalf("starts = %d, want 2", child.starts)
	}
}

func TestWatchdogLoopStaleHealthRestarts(t *testing.T) {
	sup := support.NewSupervisor(support.Policy{MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond, MaxRestarts: 5, HeartbeatTimeout: 5 * time.Millisecond}, time.Now)
	child := &fakeChild{name: "shield", script: []bool{true}}
	// The process is alive but the health probe always fails: the heartbeat
	// goes stale and the loop restarts it.
	err := watchdogLoop(context.Background(), sup, child, func(context.Context) bool { return false },
		func(support.RecoveryEvent) {}, 2*time.Millisecond, false)
	_ = err
	if child.starts < 2 {
		t.Fatalf("starts = %d, want a restart from a stale heartbeat", child.starts)
	}
}

func TestWatchdogLoopCancelStopsChild(t *testing.T) {
	sup := support.NewSupervisor(fastPolicy(), time.Now)
	child := &fakeChild{name: "x", script: []bool{true}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := watchdogLoop(ctx, sup, child, nil, func(support.RecoveryEvent) {}, time.Millisecond, false); err != nil {
		t.Fatal(err)
	}
	if child.starts != 1 || child.stops != 1 {
		t.Fatalf("starts=%d stops=%d", child.starts, child.stops)
	}
}

func TestDispatchRecoveryWebhook(t *testing.T) {
	var got map[string]any
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		got = body
		mu.Unlock()
	}))
	defer srv.Close()
	ev := support.RecoveryEvent{Process: "dashboard", Action: "restart", Reason: "process is not running", Restarts: 1}
	if err := dispatchRecoveryWebhook(context.Background(), srv.URL, ev); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got["text"] == nil || got["event"] == nil {
		t.Fatalf("payload = %v", got)
	}
	// No URL is a no-op; an error status is an error.
	if err := dispatchRecoveryWebhook(context.Background(), "", ev); err != nil {
		t.Fatal(err)
	}
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer fail.Close()
	if err := dispatchRecoveryWebhook(context.Background(), fail.URL, ev); err == nil {
		t.Fatal("a 500 webhook was accepted")
	}
}

func TestRecoveryEventLogAndFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	ev := support.RecoveryEvent{Process: "dashboard", Action: "restart", Reason: "dead", Restarts: 1}
	if err := appendRecoveryEvent(path, ev); err != nil {
		t.Fatal(err)
	}
	if err := watchdogFlushHook(path)("dashboard"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"action":"restart"`) || !strings.Contains(lines[1], `"kind":"watchdog-flush"`) {
		t.Fatalf("audit log:\n%s", raw)
	}
	// An empty path is a no-op, not an error.
	if err := appendRecoveryEvent("", ev); err != nil {
		t.Fatal(err)
	}
	if err := watchdogFlushHook("")("x"); err != nil {
		t.Fatal(err)
	}
}

func TestHealthCheck(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer okSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer badSrv.Close()
	if healthCheck("", time.Second) != nil {
		t.Fatal("an empty URL must yield no probe")
	}
	if !healthCheck(okSrv.URL, time.Second)(context.Background()) {
		t.Fatal("a 200 health endpoint failed")
	}
	if healthCheck(badSrv.URL, time.Second)(context.Background()) {
		t.Fatal("a 503 health endpoint passed")
	}
	if healthCheck("http://127.0.0.1:1/", 100*time.Millisecond)(context.Background()) {
		t.Fatal("an unreachable endpoint passed")
	}
}
