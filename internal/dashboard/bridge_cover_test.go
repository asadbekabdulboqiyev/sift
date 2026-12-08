package dashboard

// bridge_cover_test.go — lifecycle, telemetry and attestation coverage for
// EngineBridge (bridge.go). Every path that returns normally is driven here;
// the bridge has no os.Exit, so the whole state machine is testable in-process.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/metrics"
)

// newTestBridge builds a bridge whose attestation data dir lands in a temp
// directory: getDashboardDataDir derives it from the user config dir, which
// follows HOME / XDG_CONFIG_HOME.
func newTestBridge(t *testing.T) (*EngineBridge, *Server, *RunConfig) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	srv := NewServer()
	b := NewEngineBridge(srv)
	cfg := &RunConfig{
		TargetURL:       "https://example.com/",
		Users:           4,
		DurationSeconds: 10,
		RateLimit:       100,
		Profile:         "steady",
	}
	return b, srv, cfg
}

func serverState(s *Server) *RunState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.runState
}

func serverSnapshot(s *Server) *LiveSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot
}

func serverHistory(s *Server) []HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]HistoryEntry(nil), s.history...)
}

func TestBridgeAttachEngineSinkBeforeStart(t *testing.T) {
	b := NewEngineBridge(NewServer())
	if got := b.AttachEngineSink(); got != nil {
		t.Fatalf("AttachEngineSink before StartRun = %v, want nil", got)
	}
}

func TestBridgeRunLifecycle(t *testing.T) {
	b, srv, cfg := newTestBridge(t)

	b.StartRun(cfg)
	// Backdate the start so elapsed time is deterministically positive even
	// when the platform clock granularity makes an immediate completion
	// measure zero elapsed (on Windows CI this produced duration_ns 0
	// attestation rejections and progress stuck at 100).
	b.mu.Lock()
	b.startTime = time.Now().Add(-2 * time.Second)
	b.mu.Unlock()
	if b.IsStopped() {
		t.Fatal("fresh run reports stopped")
	}

	if b.collector == nil || b.coordKey == nil || b.workerKey == nil {
		t.Fatalf("attestation not initialised: collector=%v coord=%v worker=%v",
			b.collector, b.coordKey, b.workerKey)
	}
	if _, err := os.Stat(filepath.Join(b.attestDataDir, "operator.key")); err != nil {
		t.Errorf("operator key not persisted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.attestDataDir, "bundles", b.runID)); err != nil {
		t.Errorf("bundle dir not created: %v", err)
	}

	state := serverState(srv)
	if state == nil || state.Status != "running" || state.Config != cfg {
		t.Fatalf("run state after StartRun = %+v", state)
	}
	if state.Duration != 10*time.Second {
		t.Errorf("duration = %v, want 10s", state.Duration)
	}

	// Per-request path: one clean 200, one transport error with no status
	// (recorded as 500) and one explicit 503.
	b.RecordRequest(200, 12*time.Millisecond, false)
	b.RecordRequest(0, 5*time.Millisecond, true)
	b.RecordRequest(503, 7*time.Millisecond, true)

	snap := serverSnapshot(srv)
	if snap.TotalReq != 3 {
		t.Errorf("TotalReq = %d, want 3", snap.TotalReq)
	}
	if snap.TotalErrors != 2 {
		t.Errorf("TotalErrors = %d, want 2", snap.TotalErrors)
	}
	if snap.ErrorRate < 66 || snap.ErrorRate > 67 {
		t.Errorf("ErrorRate = %v, want ~66.7", snap.ErrorRate)
	}
	if snap.StatusCodes[200] != 1 || snap.StatusCodes[503] != 1 {
		t.Errorf("StatusCodes = %v", snap.StatusCodes)
	}
	if snap.P50Latency <= 0 || snap.P99Latency <= 0 || snap.MaxLatency <= 0 || snap.AvgLatency <= 0 {
		t.Errorf("latency percentiles not filled: %+v", snap)
	}
	if snap.RPS <= 0 {
		t.Errorf("RPS = %v, want > 0", snap.RPS)
	}

	// Once the engine feeds the collector, RecordRequest must not feed it too.
	coll := b.AttachEngineSink()
	if coll == nil {
		t.Fatal("AttachEngineSink returned nil after StartRun")
	}
	before := len(coll.Records())
	b.RecordRequest(200, time.Millisecond, false)
	if got := len(coll.Records()); got != before {
		t.Errorf("engine-fed collector received %d extra record(s)", got-before)
	}

	// nil snapshots are ignored; real ones replace the server snapshot.
	// RecordRequest above pushed its own snapshot, so re-read the current one.
	current := serverSnapshot(srv)
	b.PushSnapshot(nil)
	if serverSnapshot(srv) != current {
		t.Error("nil snapshot changed the server snapshot")
	}
	pushed := &LiveSnapshot{TotalReq: 42, StatusCodes: map[int]uint64{200: 42}}
	b.PushSnapshot(pushed)
	if serverSnapshot(srv) != pushed {
		t.Error("pushed snapshot was not forwarded")
	}

	// Stopping the run reveals the terminal state and blocks further snapshots.
	b.StopRun()
	if !b.IsStopped() {
		t.Fatal("IsStopped = false after StopRun")
	}
	if got := serverState(srv).Status; got != "stopped" {
		t.Errorf("state after StopRun = %q", got)
	}
	b.PushSnapshot(pushed)
	if serverSnapshot(srv) != pushed {
		t.Error("snapshot pushed into a stopped run should be ignored")
	}

	// The second StopRun is a no-op and must not panic on a closed channel.
	b.StopRun()

	// Completing a stopped run keeps "stopped" and still records history.
	before2 := len(serverHistory(srv))
	b.RunComplete()
	history := serverHistory(srv)
	if len(history) != before2+1 {
		t.Fatalf("history entries = %d, want %d", len(history), before2+1)
	}
	entry := history[len(history)-1]
	if !strings.HasPrefix(entry.ID, "run-") {
		t.Errorf("history ID = %q", entry.ID)
	}
	if entry.Result.TotalRequests != 42 {
		t.Errorf("history total requests = %d, want 42 (from last snapshot)", entry.Result.TotalRequests)
	}
	if entry.Duration == "" {
		t.Error("history duration is empty")
	}
	if entry.Config.TargetURL != cfg.TargetURL {
		t.Errorf("history config target = %q", entry.Config.TargetURL)
	}
	final := serverState(srv)
	if final.Status != "stopped" {
		t.Errorf("final state = %q, want stopped", final.Status)
	}
	// The run finished in milliseconds of a 10s window, so the completion
	// state carries the real (tiny) progress rather than a hard-coded 100.
	if final.Progress <= 0 || final.Progress >= 100 {
		t.Errorf("final progress = %v, want 0 < p < 100", final.Progress)
	}

	// Attestation was emitted and the bundle is on disk.
	srv.attestMu.RLock()
	info := srv.attestInfo
	srv.attestMu.RUnlock()
	if !info.Exists {
		t.Fatalf("attestation info not set: %+v", info)
	}
	if info.RunID != b.runID {
		t.Errorf("attestation run id = %q, want %q", info.RunID, b.runID)
	}
	if !strings.HasSuffix(info.Fingerprint, "...") || len(info.PubKeyHex) < 16 {
		t.Errorf("attestation fingerprint = %q (key %q)", info.Fingerprint, info.PubKeyHex)
	}
	raw, err := os.ReadFile(info.BundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("bundle is not JSON: %v", err)
	}
	if got, ok := bundle["format"].(string); !ok || got == "" {
		t.Errorf("bundle format = %v, want a non-empty string", bundle["format"])
	}
	runObj, ok := bundle["run"].(map[string]any)
	if !ok {
		t.Fatalf("bundle has no run object: %v", bundle["run"])
	}
	if got := runObj["target"]; got != cfg.TargetURL {
		t.Errorf("bundle run.target = %v, want %q", got, cfg.TargetURL)
	}
	if _, err := os.Stat(info.SamplesPath); err != nil {
		t.Errorf("samples sidecar missing: %v", err)
	}

	// A second completion is ignored: no duplicate history.
	b.RunComplete()
	if got := len(serverHistory(srv)); got != len(history) {
		t.Errorf("second RunComplete added %d entr(ies)", got-len(history))
	}
	// StopRun after completion is a no-op.
	b.StopRun()
	if got := serverState(srv).Status; got != "stopped" {
		t.Errorf("state after late StopRun = %q", got)
	}
}

func TestBridgeRunFailed(t *testing.T) {
	b, srv, cfg := newTestBridge(t)
	b.StartRun(cfg)

	b.RunFailed(errors.New("connection refused"))
	state := serverState(srv)
	if state.Status != "failed" || state.Error != "connection refused" {
		t.Fatalf("failed state = %+v", state)
	}
	if len(serverHistory(srv)) != 0 {
		t.Error("failed run must not be added to history")
	}

	// A second failure is ignored and does not overwrite the message.
	b.RunFailed(errors.New("other"))
	if got := serverState(srv).Error; got != "connection refused" {
		t.Errorf("late RunFailed overwrote the error: %q", got)
	}

	// A nil error still marks the run failed, with an empty message.
	b2, srv2, _ := newTestBridge(t)
	b2.StartRun(nil)
	b2.RunFailed(nil)
	if got := serverState(srv2); got.Status != "failed" || got.Error != "" {
		t.Errorf("nil-error failure state = %+v", got)
	}
}

func TestBridgeBeforeStartGuards(t *testing.T) {
	b := NewEngineBridge(NewServer())

	b.PushSnapshot(&LiveSnapshot{TotalReq: 1})
	if serverSnapshot(b.server).TotalReq != 0 {
		t.Error("snapshot pushed before StartRun must be ignored")
	}

	b.RecordRequest(200, time.Millisecond, false)
	if b.totalReqs != 0 {
		t.Errorf("RecordRequest before StartRun counted %d request(s)", b.totalReqs)
	}

	b.finish(false, "")
	if b.finished {
		t.Error("finish without a config must not mark the bridge finished")
	}

	// StopRun on a never-started bridge closes its channel and publishes
	// "stopped" with a zero progress.
	b.StopRun()
	if !b.IsStopped() {
		t.Error("StopRun before StartRun did not set stopped")
	}
	state := serverState(b.server)
	if state.Status != "stopped" || state.Progress != 0 || state.Duration != 0 {
		t.Errorf("pre-start stopped state = %+v", state)
	}
}

func TestBridgeSnapshotFromTelemetry(t *testing.T) {
	b := NewEngineBridge(NewServer())
	if got := b.SnapshotFromTelemetry(nil); got != nil {
		t.Fatalf("SnapshotFromTelemetry(nil) = %+v", got)
	}

	tel := metrics.NewTelemetry()
	// Mirror the engine: each request is recorded on a named step (which is
	// wired through AddStep) and on Overall (the latency snapshot source).
	// Overall is never a Step, so assigning it into Steps directly would
	// double-count totals and bypass the aggregate counters.
	step := metrics.NewStepStats("checkout")
	step.Record(10*time.Millisecond, 200, "")
	step.Record(30*time.Millisecond, 500, "server error")
	tel.AddStep(step)
	tel.Overall.Record(10*time.Millisecond, 200, "")
	tel.Overall.Record(30*time.Millisecond, 500, "server error")
	tel.ActiveUsers.Store(4)

	snap := b.SnapshotFromTelemetry(tel)
	if snap.TotalReq != 2 || snap.TotalErrors != 1 {
		t.Errorf("telemetry totals = %d/%d", snap.TotalReq, snap.TotalErrors)
	}
	if snap.ErrorRate != 50 {
		t.Errorf("ErrorRate = %v, want 50", snap.ErrorRate)
	}
	if snap.ActiveUsers != 4 {
		t.Errorf("ActiveUsers = %d", snap.ActiveUsers)
	}
	if snap.StatusCodes[200] != 1 || snap.StatusCodes[500] != 1 {
		t.Errorf("StatusCodes = %v", snap.StatusCodes)
	}
	if snap.P50Latency <= 0 || snap.MaxLatency < 30 {
		t.Errorf("latency fields = %+v", snap)
	}
}

func TestBridgeAttestationSkipsAndFailures(t *testing.T) {
	// No collector: emitAttestation is a silent no-op.
	b := NewEngineBridge(NewServer())
	if err := b.emitAttestation(0); err != nil {
		t.Errorf("emitAttestation without a collector: %v", err)
	}

	// A data dir that cannot be created makes emission fail; RunComplete
	// swallows the error and leaves the attestation info unset.
	b2, srv, _ := newTestBridge(t)
	b2.StartRun(&RunConfig{TargetURL: "https://example.com/", DurationSeconds: 5})
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	b2.mu.Lock()
	b2.attestDataDir = filepath.Join(file, "data")
	b2.mu.Unlock()
	b2.RunComplete()

	srv.attestMu.RLock()
	info := srv.attestInfo
	srv.attestMu.RUnlock()
	if info.Exists {
		t.Errorf("attestation info set despite a broken data dir: %+v", info)
	}
	if got := len(serverHistory(srv)); got != 1 {
		t.Errorf("history entries after attestation failure = %d, want 1", got)
	}
	if state := serverState(srv); state.Status != "completed" {
		t.Errorf("final state after attestation failure = %q, want completed", state.Status)
	}
}

func TestBridgeRunCompletionTimingConsistency(t *testing.T) {
	b, srv, cfg := newTestBridge(t)
	b.StartRun(cfg)
	// Backdate the start so elapsed time is deterministically positive even
	// when the platform clock granularity makes an immediate completion
	// measure zero elapsed (on Windows CI this produced duration_ns 0
	// attestation rejections and progress stuck at 100).
	b.mu.Lock()
	b.startTime = time.Now().Add(-2 * time.Second)
	b.mu.Unlock()

	// Deterministic snapshot so history/result is populated without relying on
	// engine timing.
	b.PushSnapshot(&LiveSnapshot{
		TotalReq:    3,
		TotalErrors: 1,
		ErrorRate:   33.3,
		RPS:         10,
		P50Latency:  1,
		P95Latency:  2,
		P99Latency:  3,
		AvgLatency:  1.5,
		MaxLatency:  3,
		StatusCodes: map[int]uint64{200: 2, 500: 1},
	})

	b.RunComplete()

	state := serverState(srv)
	history := serverHistory(srv)
	if len(history) != 1 {
		t.Fatalf("history entries = %d, want 1", len(history))
	}
	entry := history[0]

	if state.Status != "completed" {
		t.Fatalf("final state status = %q, want completed", state.Status)
	}
	if state.StartTime.IsZero() || state.EndTime.IsZero() {
		t.Fatalf("run state times must be set: start=%v end=%v", state.StartTime, state.EndTime)
	}
	if state.EndTime.Before(state.StartTime) {
		t.Fatalf("end_time before start_time: start=%v end=%v", state.StartTime, state.EndTime)
	}
	if state.Elapsed < 0 {
		t.Fatalf("elapsed must be non-negative: %v", state.Elapsed)
	}
	if got := state.EndTime.Sub(state.StartTime); got != state.Elapsed {
		t.Fatalf("end-start=%v, want elapsed=%v", got, state.Elapsed)
	}
	if entry.Duration != state.Elapsed.Round(time.Millisecond).String() {
		t.Fatalf("history duration=%q, want %q", entry.Duration, state.Elapsed.Round(time.Millisecond).String())
	}

	srv.attestMu.RLock()
	info := srv.attestInfo
	srv.attestMu.RUnlock()
	if !info.Exists {
		t.Fatal("attestation info not set for completed run")
	}
	raw, err := os.ReadFile(info.BundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("bundle is not JSON: %v", err)
	}
	run, _ := bundle["run"].(map[string]any)
	durNS, _ := run["duration_ns"].(float64)
	if int64(durNS) != state.Elapsed.Nanoseconds() {
		t.Fatalf("attestation duration_ns=%v, want %v (history/state elapsed)", int64(durNS), state.Elapsed.Nanoseconds())
	}
	if run["target"] != cfg.TargetURL {
		t.Fatalf("attestation target=%v, want %q", run["target"], cfg.TargetURL)
	}
}

func TestBridgeHelpers(t *testing.T) {
	if got := latencyMillis(1500 * time.Microsecond); got != 1.5 {
		t.Errorf("latencyMillis = %v, want 1.5", got)
	}

	if got := cloneStatusCodes(nil); got == nil || len(got) != 0 {
		t.Errorf("cloneStatusCodes(nil) = %v", got)
	}
	in := map[int]uint64{200: 3, 500: 1}
	out := cloneStatusCodes(in)
	if out[200] != 3 || out[500] != 1 {
		t.Errorf("clone = %v", out)
	}
	out[200] = 99
	if in[200] != 3 {
		t.Error("cloneStatusCodes aliased the input map")
	}

	id := defaultWorkerIDBridge()
	if !strings.Contains(id, "-") {
		t.Errorf("worker id %q should end with the pid", id)
	}
}

// TestBridgeLatePushCannotResurrectRunning hammers PushSnapshot and
// RecordRequest concurrently with RunComplete: whatever the interleaving,
// once completion is published a late streamer tick must never flip the
// state back to "running" (generation+publish-lock ordering).
func TestBridgeLatePushCannotResurrectRunning(t *testing.T) {
	for iter := 0; iter < 25; iter++ {
		b, srv, cfg := newTestBridge(t)
		b.StartRun(cfg)

		var wg sync.WaitGroup
		stop := make(chan struct{})
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if g%2 == 0 {
						b.PushSnapshot(&LiveSnapshot{StatusCodes: map[int]uint64{200: 1}, TotalReq: 1})
					} else {
						b.RecordRequest(200, time.Millisecond, false)
					}
				}
			}(g)
		}

		b.RunComplete()
		close(stop)
		wg.Wait()

		// One more push after everything has drained: still terminal.
		b.PushSnapshot(&LiveSnapshot{StatusCodes: map[int]uint64{200: 1}, TotalReq: 99})
		if st := serverState(srv); st == nil || st.Status != "completed" {
			t.Fatalf("iter %d: run state = %+v, want completed (late push resurrected it)", iter, st)
		}

		// And a fresh run must publish running again.
		b.StartRun(cfg)
		if st := serverState(srv); st == nil || st.Status != "running" {
			t.Fatalf("iter %d: restarted run state = %+v, want running", iter, st)
		}
	}
}
