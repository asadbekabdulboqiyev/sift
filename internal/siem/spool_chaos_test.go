package siem

// spool_chaos_test.go - disk-backed spill under a mid-run SIEM disconnect.
//
// The promise of the spool is "no event is lost when the SIEM goes away": a
// failed delivery is appended to the spool file, and ReplaySpool re-sends it
// once the endpoint is healthy. These tests break the endpoint mid-run and
// mid-replay and count what the endpoint finally received.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// flakySIEM is a webhook that fails while down is set and records every event
// it accepts. failAfter > 0 makes it fail again after that many more events
// (a mid-replay disconnect).
type flakySIEM struct {
	down      atomic.Bool
	failAfter atomic.Int64
	mu        sync.Mutex
	received  []string
}

func (f *flakySIEM) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.mu.Lock()
		f.received = append(f.received, ev.Message)
		f.mu.Unlock()
		// failAfter counts accepted events: when the last one is accepted the
		// endpoint goes down, so the next delivery fails.
		if f.failAfter.Load() > 0 && f.failAfter.Add(-1) == 0 {
			f.down.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	})
}

func (f *flakySIEM) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.received...)
}

func chaosEvent(i int) Event {
	return Event{
		Timestamp: time.Now().UTC(),
		Source:    "sift.chaos",
		Severity:  "high",
		Message:   fmt.Sprintf("chaos-event-%03d", i),
		Fields:    map[string]string{"n": fmt.Sprint(i)},
	}
}

// spoolLines counts the persisted events (the file is JSON lines).
func spoolLines(t *testing.T, dir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, spoolFileName))
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// TestSpoolChaosMidRunDisconnectReplaysWithoutLoss kills the SIEM mid-run,
// proves every event landed on disk, then replays after recovery and asserts
// each event was delivered exactly once.
func TestSpoolChaosMidRunDisconnectReplaysWithoutLoss(t *testing.T) {
	siemSrv := &flakySIEM{}
	siemSrv.down.Store(true)
	srv := httptest.NewServer(siemSrv.handler())
	defer srv.Close()

	spoolDir := t.TempDir()
	sink, err := NewSink(SinkConfig{URL: srv.URL, Capacity: 2, SpoolDir: spoolDir, MaxAttempts: 1, HTTPClient: &http.Client{Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	const total = 40
	ctx := context.Background()
	for i := 0; i < total; i++ {
		if err := sink.Emit(ctx, chaosEvent(i)); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if got := spoolLines(t, spoolDir); got != total {
		t.Fatalf("spool holds %d events, want %d (events were lost)", got, total)
	}
	if got := len(siemSrv.messages()); got != 0 {
		t.Fatalf("the down SIEM received %d events", got)
	}

	// Recover, replay, and prove exactly-once delivery.
	siemSrv.down.Store(false)
	if err := sink.ReplaySpool(ctx); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if got := spoolLines(t, spoolDir); got != 0 {
		t.Fatalf("spool not truncated after a clean replay: %d lines", got)
	}
	assertExactlyOnce(t, siemSrv.messages(), total)
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestSpoolChaosMidReplayDisconnectKeepsRemainder disconnects the SIEM again
// halfway through the replay: the delivered prefix must stay delivered and the
// remainder must stay on disk for the next replay.
func TestSpoolChaosMidReplayDisconnectKeepsRemainder(t *testing.T) {
	siemSrv := &flakySIEM{}
	siemSrv.down.Store(true)
	srv := httptest.NewServer(siemSrv.handler())
	defer srv.Close()

	spoolDir := t.TempDir()
	sink, err := NewSink(SinkConfig{URL: srv.URL, Capacity: 2, SpoolDir: spoolDir, MaxAttempts: 1, HTTPClient: &http.Client{Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	const total = 30
	ctx := context.Background()
	for i := 0; i < total; i++ {
		if err := sink.Emit(ctx, chaosEvent(i)); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := spoolLines(t, spoolDir); got != total {
		t.Fatalf("spool = %d, want %d", got, total)
	}

	// Recover, then fail again after 10 accepted events.
	siemSrv.down.Store(false)
	siemSrv.failAfter.Store(10)
	if err := sink.ReplaySpool(ctx); err == nil {
		t.Fatal("replay with a mid-way disconnect returned no error")
	}
	delivered := len(siemSrv.messages())
	if delivered != 10 {
		t.Fatalf("delivered %d before the disconnect, want 10", delivered)
	}
	if got := spoolLines(t, spoolDir); got != total-delivered {
		t.Fatalf("spool after partial replay = %d, want %d", got, total-delivered)
	}

	// Second recovery: the remainder replays and nothing is duplicated.
	siemSrv.down.Store(false)
	siemSrv.failAfter.Store(0)
	if err := sink.ReplaySpool(ctx); err != nil {
		t.Fatalf("second replay: %v", err)
	}
	if got := spoolLines(t, spoolDir); got != 0 {
		t.Fatalf("spool not empty after recovery: %d", got)
	}
	assertExactlyOnce(t, siemSrv.messages(), total)
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestSpoolChaosCorruptLinePreserved proves an unreadable spool line is never
// silently discarded: it survives the replay and the valid events still go.
func TestSpoolChaosCorruptLinePreserved(t *testing.T) {
	siemSrv := &flakySIEM{}
	srv := httptest.NewServer(siemSrv.handler())
	defer srv.Close()

	spoolDir := t.TempDir()
	sink, err := NewSink(SinkConfig{URL: srv.URL, SpoolDir: spoolDir, MaxAttempts: 1, HTTPClient: &http.Client{Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(chaosEvent(1))
	corrupt := []byte("{not json\n")
	content := append(append(corrupt, line...), '\n')
	if err := os.WriteFile(filepath.Join(spoolDir, spoolFileName), content, 0o600); err != nil {
		t.Fatal(err)
	}
	// The undecodable line keeps the replay "incomplete" by design: it is
	// preserved verbatim and reported, never silently dropped.
	if err := sink.ReplaySpool(context.Background()); err == nil {
		t.Fatal("replay with a corrupt line returned no error")
	}
	raw, err := os.ReadFile(filepath.Join(spoolDir, spoolFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "{not json") {
		t.Fatalf("the undecodable line was dropped: %q", raw)
	}
	if len(siemSrv.messages()) != 1 {
		t.Fatalf("valid event not delivered: %v", siemSrv.messages())
	}
	if err := sink.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// assertExactlyOnce checks the multiset of delivered messages.
func assertExactlyOnce(t *testing.T, got []string, total int) {
	t.Helper()
	counts := map[string]int{}
	for _, m := range got {
		counts[m]++
	}
	if len(counts) != total {
		t.Fatalf("delivered %d unique events, want %d", len(counts), total)
	}
	for i := 0; i < total; i++ {
		msg := fmt.Sprintf("chaos-event-%03d", i)
		if counts[msg] != 1 {
			t.Fatalf("event %q delivered %d times, want exactly once", msg, counts[msg])
		}
	}
}
