package audit360

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// TestLoadPointBattery pins 100 telemetry reads: values are clamped and
// rounded, and a point is safe only with a real sample and both thresholds met.
func TestLoadPointBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run(fmt.Sprintf("load-%03d", i), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			users := rng.Intn(300) - 20 // includes negatives
			rps := rng.Float64()*4000 - 100
			p99 := rng.Float64()*3000 - 50
			errPct := rng.Float64()*12 - 1
			total := uint64(rng.Intn(200))
			if rng.Intn(10) == 0 {
				p99 = math.NaN()
			}
			if rng.Intn(10) == 0 {
				rps = math.Inf(1)
			}
			breached := rng.Intn(2) == 0
			p := loadPoint(time.Duration(i)*250*time.Millisecond, users, rps, p99, errPct, total, breached)
			if p.TMS != i*250 {
				t.Fatalf("t_ms = %d, want %d", p.TMS, i*250)
			}
			if p.Users < 0 || p.RPS < 0 || p.P99MS < 0 || p.ErrorPct < 0 {
				t.Fatalf("negative value in %+v", p)
			}
			if math.IsNaN(p.RPS) || math.IsInf(p.RPS, 0) || math.IsNaN(p.P99MS) || math.IsNaN(p.ErrorPct) {
				t.Fatalf("non-finite value survived in %+v", p)
			}
			if p.Requests != total || p.Breached != breached {
				t.Fatalf("passthrough lost: %+v", p)
			}
			wantSafe := total >= 5 && p.Users >= 1 && p.ErrorPct <= 5 && p.P99MS <= 2000
			if p.Safe != wantSafe {
				t.Fatalf("safe = %v, want %v (%+v)", p.Safe, wantSafe, p)
			}
		})
	}
}

// TestWeaknessEventsBattery pins 100 generated finding sets: indices run 1..N
// across successive calls, a path is never streamed twice, and every event is
// complete enough for the War Room card.
func TestWeaknessEventsBattery(t *testing.T) {
	titles := []string{"SQL injection", "Reflected XSS", "Open redirect", "Weak TLS", "Open port 22", "IDOR", "Missing CSP"}
	sevs := []string{"critical", "high", "medium", "low", "info"}
	for i := 0; i < 100; i++ {
		t.Run(fmt.Sprintf("weak-%03d", i), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i) + 77))
			n := 1 + rng.Intn(12)
			fs := make([]Finding, 0, n)
			for j := 0; j < n; j++ {
				fs = append(fs, Finding{
					Title:         titles[rng.Intn(len(titles))],
					Severity:      sevs[rng.Intn(len(sevs))],
					ImpactSummary: []string{"Data Leak", "Account Takeover", "Denial of Service"}[rng.Intn(3)],
					Evidence:      "observed",
					Source:        "security_scan",
				})
			}
			seen := map[string]bool{}
			next := 0
			first := weaknessEvents("https://t.example.com", fs, seen, &next)
			// A second pass over the same findings must add nothing.
			second := weaknessEvents("https://t.example.com", fs, seen, &next)
			if len(second) != 0 {
				t.Fatalf("second pass re-streamed %d paths", len(second))
			}
			if len(first) == 0 {
				t.Fatalf("no weakness events for %d findings", n)
			}
			// New findings extend the numbering instead of restarting it.
			extra := weaknessEvents("https://t.example.com", []Finding{{Title: "Brand new weakness", Severity: "high"}}, seen, &next)
			all := append(first, extra...)
			for k, ev := range all {
				if ev.Type != LiveWeakness || ev.Weakness == nil {
					t.Fatalf("event %d = %+v", k, ev)
				}
				w := ev.Weakness
				if w.Index != k+1 {
					t.Fatalf("index = %d at position %d, want %d", w.Index, k, k+1)
				}
				if strings.TrimSpace(w.Title) == "" || w.Score <= 0 || w.Score > 10 {
					t.Fatalf("incomplete weakness: %+v", w)
				}
				switch w.Severity {
				case "critical", "high", "medium", "low", "info":
				default:
					t.Fatalf("bad severity %q", w.Severity)
				}
			}
		})
	}
}

// TestSealEventLabels pins the three seal steps and their labels.
func TestSealEventLabels(t *testing.T) {
	for _, step := range []string{SealSigned, SealMerkle, SealWitness} {
		ev := sealEvent(step, SealRunning, "d", "cert")
		if ev.Type != LiveSeal || ev.Seal == nil {
			t.Fatalf("event = %+v", ev)
		}
		if ev.Seal.Label == "" {
			t.Fatalf("step %q has no label", step)
		}
		if ev.Seal.Step != step || ev.Seal.Status != SealRunning || ev.Seal.CertificateID != "cert" {
			t.Fatalf("seal = %+v", ev.Seal)
		}
	}
}

// drainSeal collects seal events until the terminal event or the deadline.
func drainSeal(t *testing.T, ch <-chan Event, want int) []SealStep {
	t.Helper()
	var out []SealStep
	deadline := time.After(45 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return out
			}
			if ev.Type == LiveSeal && ev.Live != nil && ev.Live.Seal != nil {
				out = append(out, *ev.Live.Seal)
			}
			if ev.Type == "completed" || ev.Type == "failed" {
				return out
			}
		case <-deadline:
			t.Fatalf("timed out after %d seal steps: %+v", len(out), out)
		}
	}
}

// TestManagerSealTailStreamsAnchor covers the real seal tail: with an anchorer
// installed the stream reports the Merkle anchor and the witness state, and
// the completed report carries the bundle.
func TestManagerSealTailStreamsAnchor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	m := NewManagerWithSignerKey(filepath.Join(t.TempDir(), "audit360-key.pem"))
	m.SetSealAnchorer(func(rep *Audit360Report) (*translog.Bundle, error) {
		return &translog.Bundle{LeafIndex: 7, TreeHead: translog.TreeHead{RootHash: strings.Repeat("ab", 32)}}, nil
	})
	id, err := m.Start(context.Background(), srv.URL, 5*time.Second, "", ModePassive)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ch, cancel, ok := m.Subscribe(id)
	if !ok {
		t.Fatal("Subscribe failed")
	}
	defer cancel()
	steps := drainSeal(t, ch, 3)
	byStep := map[string]SealStep{}
	for _, st := range steps {
		byStep[st.Step] = st
	}
	if byStep[SealMerkle].Status != SealCompleted {
		t.Fatalf("merkle step = %+v, want completed", byStep[SealMerkle])
	}
	if byStep[SealWitness].Status != SealSkipped {
		t.Fatalf("witness step = %+v, want skipped without a cosignature", byStep[SealWitness])
	}
	st, _ := m.Get(id)
	if st == nil || st.Report == nil || st.Report.Transparency == nil {
		t.Fatalf("completed report lost the transparency bundle: %+v", st)
	}
}

// TestManagerSealTailWithoutAnchorer pins the honest fallback: without an
// anchorer the stream says skipped, never completed.
func TestManagerSealTailWithoutAnchorer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	m := NewManagerWithSignerKey(filepath.Join(t.TempDir(), "audit360-key.pem"))
	id, err := m.Start(context.Background(), srv.URL, 5*time.Second, "", ModePassive)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ch, cancel, ok := m.Subscribe(id)
	if !ok {
		t.Fatal("Subscribe failed")
	}
	defer cancel()
	steps := drainSeal(t, ch, 2)
	for _, st := range steps {
		if st.Step == SealMerkle || st.Step == SealWitness {
			if st.Status != SealSkipped {
				t.Fatalf("step %q = %q without an anchorer, want skipped", st.Step, st.Status)
			}
		}
	}
	if len(steps) == 0 {
		t.Fatal("no seal events at all")
	}
}

// TestLiveReplayBattery pins 100 replay windows: sequence numbers are
// monotonic, the ring keeps only the newest liveLogCap events, liveSince(after)
// returns exactly the buffered events after the cursor, and a subscriber sees
// the event it was published.
func TestLiveReplayBattery(t *testing.T) {
	for i := 0; i < 100; i++ {
		t.Run(fmt.Sprintf("replay-%03d", i), func(t *testing.T) {
			ch := make(chan Event, 64)
			j := &job{subs: map[chan Event]struct{}{ch: {}}}
			n := 1 + i*7%450
			for k := 0; k < n; k++ {
				j.publishLive(sealEvent(SealMerkle, SealRunning, fmt.Sprintf("e%d", k), ""))
			}
			all := j.liveSince(0)
			wantLen := n
			if wantLen > liveLogCap {
				wantLen = liveLogCap
			}
			if len(all) != wantLen {
				t.Fatalf("replayed %d events, want %d (published %d)", len(all), wantLen, n)
			}
			firstSeq := uint64(n - wantLen + 1)
			for k, ev := range all {
				if ev.Seq != firstSeq+uint64(k) {
					t.Fatalf("event %d has seq %d, want %d", k, ev.Seq, firstSeq+uint64(k))
				}
			}
			if last := all[len(all)-1]; last.Seq != uint64(n) {
				t.Fatalf("last seq = %d, want %d", last.Seq, n)
			}

			cut := uint64(i * 13 % n)
			got := j.liveSince(cut)
			want := 0
			for seq := firstSeq; seq <= uint64(n); seq++ {
				if seq > cut {
					want++
				}
			}
			if len(got) != want {
				t.Fatalf("liveSince(%d) = %d events, want %d", cut, len(got), want)
			}
			for _, ev := range got {
				if ev.Seq <= cut {
					t.Fatalf("liveSince(%d) returned seq %d", cut, ev.Seq)
				}
			}

			// The subscriber received the events too (buffer permitting).
			select {
			case ev := <-ch:
				if ev.Live == nil || ev.Live.Seq == 0 {
					t.Fatalf("subscriber got an unnumbered event: %+v", ev)
				}
			default:
				t.Fatal("subscriber received nothing")
			}
		})
	}
}

// TestManagerLiveEventsAreReplayable drives a real run and asserts the
// production wiring buffers numbered live events: after completion,
// LiveSince(0) must return them (seal events at minimum) with monotonic
// sequences starting at 1. Before the publishLive wiring fix the buffer
// stayed empty in production and reconnects lost the whole stream.
func TestManagerLiveEventsAreReplayable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	m := NewManagerWithSignerKey(filepath.Join(t.TempDir(), "audit360-key.pem"))
	id, err := m.Start(context.Background(), srv.URL, 5*time.Second, "", ModePassive)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, ok := m.Get(id)
		if ok && st.State == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not complete in time (state=%v)", st)
		}
		time.Sleep(20 * time.Millisecond)
	}

	events, ok := m.LiveSince(id, 0)
	if !ok {
		t.Fatal("LiveSince: job not found")
	}
	if len(events) == 0 {
		t.Fatal("LiveSince(0) returned no events after a completed run; live stream is not buffered")
	}
	sawSeal := false
	for i, ev := range events {
		wantSeq := uint64(i + 1)
		if ev.Seq != wantSeq {
			t.Fatalf("event %d seq=%d, want %d (monotonic from 1)", i, ev.Seq, wantSeq)
		}
		if ev.Type == LiveSeal {
			sawSeal = true
		}
	}
	if !sawSeal {
		t.Fatalf("no seal events in replay buffer: %+v", events)
	}
	last := events[len(events)-1].Seq
	if tail, _ := m.LiveSince(id, last); len(tail) != 0 {
		t.Fatalf("LiveSince(last) returned %d events, want 0", len(tail))
	}
	if mid, _ := m.LiveSince(id, events[0].Seq); len(mid) != len(events)-1 {
		t.Fatalf("LiveSince(first) returned %d events, want %d", len(mid), len(events)-1)
	}
}
