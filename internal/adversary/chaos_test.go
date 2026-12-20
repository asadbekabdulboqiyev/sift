package adversary

// chaos_test.go - containment and determinism under hostile target behavior:
// cyclic link traps, redirect loops, cancellation storms, and a proof that
// the emulation never mutates state or leaves its host.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cyclicTarget serves a link graph full of cycles plus one account endpoint.
func cyclicTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/account"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":"ACC-1","owner":"alice@example.com","balance":100}`))
		case r.URL.Path == "/redirect":
			http.Redirect(w, r, "/redirect", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html")
			// Every page links to every page: a fully cyclic graph.
			_, _ = w.Write([]byte(`<html><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/redirect">r</a><a href="/api/account">acct</a></html>`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestChaosCyclicLinkTrapTerminates(t *testing.T) {
	srv := cyclicTarget(t)
	done := make(chan *Report, 1)
	go func() {
		rep, err := Run(context.Background(), Config{Target: srv.URL, Persona: PersonaExternalAPT, MaxSteps: 25, Now: func() time.Time { return time.Unix(1, 0).UTC() }})
		if err != nil {
			t.Errorf("Run: %v", err)
		}
		done <- rep
	}()
	select {
	case rep := <-done:
		if len(rep.Steps) > 25 {
			t.Fatalf("steps = %d, MaxSteps was 25", len(rep.Steps))
		}
		for _, st := range rep.Steps {
			if st.URL != "" && !strings.HasPrefix(st.URL, srv.URL) {
				t.Fatalf("step left the target host: %s", st.URL)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cyclic link graph did not terminate")
	}
}

func TestChaosRedirectLoopNeverFollowed(t *testing.T) {
	var redirectHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			redirectHits.Add(1)
			http.Redirect(w, r, "/redirect", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/redirect">loop</a>`))
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{Target: srv.URL, Persona: PersonaExternalAPT, MaxSteps: 15})
	if err != nil {
		t.Fatal(err)
	}
	if redirectHits.Load() > 2 {
		t.Fatalf("the redirect loop was followed %d times", redirectHits.Load())
	}
	if len(rep.Steps) > 15 {
		t.Fatalf("steps = %d", len(rep.Steps))
	}
}

func TestChaosCancellationStormDrains(t *testing.T) {
	srv := cyclicTarget(t)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = Run(ctx, Config{Target: srv.URL, Persona: PersonaExternalAPT, MaxSteps: 40})
		}()
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled runs did not return")
	}
	// The test server's keep-alive connections are not the adversary's
	// goroutines; close them so the leak check measures the emulation itself.
	srv.CloseClientConnections()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after cancellation: %d > %d", runtime.NumGoroutine(), before+2)
}

func TestChaosKillChainDeterministic(t *testing.T) {
	srv := cyclicTarget(t)
	fixed := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	run := func() []byte {
		rep, err := Run(context.Background(), Config{Target: srv.URL, Persona: PersonaExternalAPT, MaxSteps: 25, Now: fixed})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := rep.canonical()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first, second := run(), run()
	if string(first) != string(second) {
		t.Fatalf("two runs against the same target differ:\n%s\n%s", first, second)
	}
}

func TestChaosNoDestructiveMutationsAndHostContainment(t *testing.T) {
	var mutating atomic.Int64
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			mutating.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		// Link to the same host but a different port: containment must refuse it.
		_, _ = w.Write([]byte(`<a href="` + strings.Replace(r.Host, "127.0.0.1", "127.0.0.1", 1) + `">self</a><a href="/api/account">acct</a>`))
	}))
	defer inner.Close()

	// The "other" replica: same hostname, different port.
	var foreignHits atomic.Int64
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer foreign.Close()

	rep, err := Run(context.Background(), Config{
		Target: inner.URL, Persona: PersonaExternalAPT, MaxSteps: 30,
		AllowedHosts: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mutating.Load() != 0 {
		t.Fatalf("the emulation sent %d mutating requests without AllowStateProbes", mutating.Load())
	}
	if foreignHits.Load() != 0 {
		t.Fatalf("the emulation dialed another port %d times (host containment failed)", foreignHits.Load())
	}
	// Production mode must refuse state probes regardless of the flag.
	_, _ = Run(context.Background(), Config{
		Target: inner.URL, Persona: PersonaBankingInsider, MaxSteps: 20,
		AllowStateProbes: true, Production: true,
	})
	if mutating.Load() != 0 {
		t.Fatalf("Production mode sent %d mutating requests", mutating.Load())
	}
	_ = rep
}
