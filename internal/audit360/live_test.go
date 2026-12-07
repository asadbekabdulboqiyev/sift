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
