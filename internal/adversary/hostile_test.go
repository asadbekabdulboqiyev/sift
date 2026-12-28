package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

func TestEmergencyStopToggleDuringConcurrentRunsRaceFree(t *testing.T) {
	// Global guard state: always clean up so other tests/packages are not poisoned.
	guard.ResetEmergencyStop()
	guard.SetCircuit(nil)
	t.Cleanup(func() {
		guard.ResetEmergencyStop()
		guard.SetCircuit(nil)
	})
	defer guard.ResetEmergencyStop()

	// A target that responds slowly/variably but always with well-formed bodies.
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case strings.Contains(r.URL.Path, "account"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"account":"ACC-1","owner":"alice@example.com","balance":100}`)
		case r.URL.Path == "/admin":
			// Toggle between 401 and 200 to exercise branches.
			if hits.Load()%2 == 0 {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, "admin ok")
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><a href="/api/account">acct</a><a href="/admin">admin</a></html>`)
		}
	}))
	defer srv.Close()

	const runners = 8
	const togglers = 2
	const iterations = 50

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, runners*iterations)

	// Concurrent adversary runs. Each uses its own circuit; the global
	// emergency latch is toggled independently.
	for i := 0; i < runners; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				c := guard.NewCircuit(guard.CircuitConfig{Threshold: 0.5, Window: time.Minute, MinSamples: 100})
				// Install as the active circuit sometimes to exercise global path.
				if (i+j)%2 == 0 {
					guard.SetCircuit(c)
				}
				rep, err := Run(ctx, Config{
					Target:  srv.URL,
					Persona: PersonaExternalAPT,
					AuthA:   map[string]string{"Authorization": "Bearer a"},
					AuthB:   map[string]string{"Authorization": "Bearer b"},
					Client:  srv.Client(),
					Circuit: c,
				})
				if err != nil {
					errCh <- fmt.Errorf("runner %d iter %d: %w", i, j, err)
					return
				}
				if rep == nil {
					errCh <- fmt.Errorf("runner %d iter %d: nil report", i, j)
					return
				}
				// Report must be internally consistent.
				if rep.Stopped == "" {
					errCh <- fmt.Errorf("runner %d iter %d: empty stop reason", i, j)
					return
				}
				if len(rep.Steps) == 0 {
					errCh <- fmt.Errorf("runner %d iter %d: no steps", i, j)
					return
				}
				// If the circuit was tripped, stop reason should reflect it OR
				// the chain may have completed a pivot first; both are defined.
				_ = c.Tripped()
			}
		}(i)
	}

	// Concurrent togglers hammer EmergencyStop/ResetEmergencyStop.
	for tgl := 0; tgl < togglers; tgl++ {
		wg.Add(1)
		go func(tgl int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				guard.EmergencyStop()
				// Yield a tiny bit by doing a cheap check; no sleeps (determinism not required, race-freedom is).
				_ = guard.CircuitTripped()
				guard.ResetEmergencyStop()
				_ = guard.CircuitTripped()
			}
		}(tgl)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Latch must end in a defined state. We force-reset and verify clean state.
	guard.ResetEmergencyStop()
	guard.SetCircuit(nil)
	if guard.CircuitTripped() {
		t.Fatal("circuit/latch still tripped after final reset")
	}
	// A fresh circuit must be clean too.
	c := guard.NewCircuit(guard.CircuitConfig{Threshold: 0.5, Window: time.Minute, MinSamples: 10})
	if c.Tripped() || c.Reason() != "" {
		t.Fatalf("fresh circuit not clean: tripped=%v reason=%q", c.Tripped(), c.Reason())
	}
	// And a run after reset must proceed normally.
	rep, err := Run(ctx, Config{
		Target:  srv.URL,
		Persona: PersonaExternalAPT,
		AuthA:   map[string]string{"Authorization": "Bearer a"},
		AuthB:   map[string]string{"Authorization": "Bearer b"},
		Client:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("post-reset run: %v", err)
	}
	if rep.Stopped == "" {
		t.Fatal("post-reset run has empty stop")
	}
}

func TestMalformedTargetResponsesNoPanic(t *testing.T) {
	// The target returns garbage: invalid UTF-8, huge headers/body, broken
	// content-types, binary junk, nested/invalid JSON, and misleading redirects.
	body := bytesRepeat([]byte{0xff, 0xfe, 0x00, 0x80, '<', 'h', 't', 'm', 'l', '>'}, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=not-a-real-charset")
			w.Header().Set("X-Weird", string([]byte{0xff, 0xfe, 0x41}))
			w.WriteHeader(http.StatusOK)
			// Link with malformed hrefs plus a valid one.
			_, _ = w.Write([]byte("<html><a href=\"http://[::1::bad\">bad</a>"))
			_, _ = w.Write([]byte("<a href=\"/api/account\">acct</a>"))
			_, _ = w.Write(body)
		case "/api/account":
			w.Header().Set("Content-Type", "application/json")
			// Invalid JSON with sensitive-looking tokens but malformed structure.
			_, _ = w.Write([]byte("{\"account\":\"ACC-1\",\"owner\":\"alice@example.com\"," + string([]byte{0xff, 0xfe}) + "}"))
		case "/admin":
			// Claim unauthorized but with broken body.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte{0x00, 0x01, 0x02, 0xff})
		case "/api/transfer":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-json-at-all\x00\xff"))
		default:
			// Random binary.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Run multiple times to exercise stateful paths.
	for i := 0; i < 5; i++ {
		rep, err := Run(ctx, Config{
			Target:           srv.URL,
			Persona:          PersonaExternalAPT,
			AuthA:            map[string]string{"Authorization": "Bearer a"},
			AuthB:            map[string]string{"Authorization": "Bearer b"},
			AllowStateProbes: true,
			Client:           srv.Client(),
		})
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if rep == nil || rep.Stopped == "" || len(rep.Steps) == 0 {
			t.Fatalf("run %d: bad report %+v", i, rep)
		}
		// Every step must have a name and a MITRE mapping.
		for _, st := range rep.Steps {
			if strings.TrimSpace(st.Name) == "" {
				t.Fatalf("run %d: step with empty name: %+v", i, st)
			}
			if st.MITRE.TechniqueID == "" {
				t.Fatalf("run %d: step missing MITRE: %+v", i, st)
			}
		}
	}
}

func TestMalformedRedirectAndOversizedBodyNoPanic(t *testing.T) {
	oversized := strings.Repeat("A", 600<<10) // > 512 KiB read limit in do()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// Redirect to an external host (must not be followed) and also to a malformed location.
			w.Header().Set("Location", "http://127.0.0.1:1/%zz")
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, `<a href="http://example.invalid/evil">x</a><a href="/api/account">ok</a>`)
		case "/api/account":
			w.Header().Set("Content-Type", "application/json")
			// Oversized body; do() caps read at 512KiB.
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"account":"ACC-1","owner":"alice@example.com","balance":100,"pad":"`)
			fmt.Fprint(w, oversized)
			fmt.Fprint(w, `"}`)
		case "/admin":
			w.Header().Set("Location", "//evil.example.com/admin")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		Target:  srv.URL,
		Persona: PersonaBankingInsider,
		AuthA:   map[string]string{"Authorization": "Bearer a"},
		AuthB:   map[string]string{"Authorization": "Bearer b"},
		Client:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Stopped == "" {
		t.Fatal("empty stopped")
	}
	// No step should have reached example.invalid.
	for _, st := range rep.Steps {
		if strings.Contains(st.URL, "example.invalid") || strings.Contains(st.URL, "evil.example.com") {
			t.Fatalf("cross-host step executed: %+v", st)
		}
	}
}

func bytesRepeat(b []byte, n int) []byte {
	out := make([]byte, 0, len(b)*n)
	for i := 0; i < n; i++ {
		out = append(out, b...)
	}
	return out
}
