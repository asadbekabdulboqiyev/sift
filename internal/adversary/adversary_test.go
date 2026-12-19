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

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

func run(t *testing.T, cfg Config) *Report {
	t.Helper()
	if cfg.Persona == "" {
		cfg.Persona = PersonaExternalAPT
	}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func TestKillChainChainsIntoBOLAPivot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><a href="/api/account">account</a></html>`)
		case "/api/account":
			fmt.Fprint(w, `{"account":"ACC-42","balance":1000,"owner":"alice@bank.example"}`)
		case "/admin":
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "login", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, "admin")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rep := run(t, Config{
		Target: srv.URL,
		AuthA:  map[string]string{"Authorization": "Bearer alice"},
		AuthB:  map[string]string{"Authorization": "Bearer bob"},
		Client: srv.Client(),
	})
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.Severity != "high" || !strings.Contains(f.Title, "BOLA") {
		t.Fatalf("finding = %+v", f)
	}
	if f.MITRE.TechniqueID == "" || f.MITRE.Tactic == "" {
		t.Fatalf("missing MITRE mapping: %+v", f.MITRE)
	}
	if rep.Stopped != "first-pivot" {
		t.Fatalf("stopped = %q, want first-pivot", rep.Stopped)
	}
	// The chain really chained: a BOLA step follows the recon step.
	var sawRecon, sawBOLA bool
	for _, st := range rep.Steps {
		if st.MITRE.TechniqueID == mitreRecon.TechniqueID {
			sawRecon = true
		}
		if strings.Contains(st.Name, "BOLA") && st.Status == 200 {
			sawBOLA = true
		}
	}
	if !sawRecon || !sawBOLA {
		t.Fatalf("chain steps = %+v", rep.Steps)
	}
}

func TestStateProbesBlockedByDefault(t *testing.T) {
	var mu sync.Mutex
	methods := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods[r.Method]++
		mu.Unlock()
		if r.URL.Path == "/api/transfer" && r.Method == http.MethodPost {
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	run(t, Config{Target: srv.URL, Client: srv.Client()})
	mu.Lock()
	posts := methods[http.MethodPost]
	mu.Unlock()
	if posts != 0 {
		t.Fatalf("POST sent without --allow-state-probes: %d", posts)
	}

	rep := run(t, Config{Target: srv.URL, Client: srv.Client(), AllowStateProbes: true})
	mu.Lock()
	posts = methods[http.MethodPost]
	mu.Unlock()
	if posts != 1 {
		t.Fatalf("POST with --allow-state-probes: %d", posts)
	}
	if len(rep.Findings) == 0 || rep.Findings[0].Severity != "medium" {
		t.Fatalf("accepted transfer probe findings = %+v", rep.Findings)
	}

	// A production target refuses state probes even when allowed.
	run(t, Config{Target: srv.URL, Client: srv.Client(), AllowStateProbes: true, Production: true})
	mu.Lock()
	posts = methods[http.MethodPost]
	mu.Unlock()
	if posts != 1 {
		t.Fatalf("production target sent a POST: %d", posts)
	}
}

func TestHostContainment(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		externalHits.Add(1)
		fmt.Fprint(w, `{"account":"EXTERNAL","balance":1}`)
	}))
	defer external.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			// Both a redirect and a link point at the third-party host.
			w.Header().Set("Location", external.URL+"/steal")
			w.WriteHeader(http.StatusFound)
			_, _ = fmt.Fprintf(w, `<a href="%s/steal">next</a>`, external.URL)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()

	rep := run(t, Config{
		Target: target.URL,
		AuthA:  map[string]string{"Authorization": "Bearer a"},
		AuthB:  map[string]string{"Authorization": "Bearer b"},
		Client: target.Client(),
	})
	if n := externalHits.Load(); n != 0 {
		t.Fatalf("the third-party host received %d request(s)", n)
	}
	for _, st := range rep.Steps {
		if strings.Contains(st.URL, "127.0.0.1") && strings.Contains(st.URL, "steal") {
			t.Fatalf("a cross-host URL was executed: %+v", st)
		}
	}
}

func TestCircuitAutoAbort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	circuit := guard.NewCircuit(guard.CircuitConfig{Threshold: 0.5, Window: time.Minute, MinSamples: 2})
	rep := run(t, Config{Target: srv.URL, Client: srv.Client(), Circuit: circuit,
		AuthA: map[string]string{"Authorization": "Bearer a"}, AuthB: map[string]string{"Authorization": "Bearer b"}})
	if !circuit.Tripped() {
		t.Fatal("the circuit did not trip on a 5xx spike")
	}
	if !strings.HasPrefix(rep.Stopped, "circuit-open") {
		t.Fatalf("stopped = %q", rep.Stopped)
	}
	blocked := false
	for _, st := range rep.Steps {
		if strings.Contains(st.Blocked, "circuit breaker") {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("no step was blocked by the circuit: %+v", rep.Steps)
	}
}

func TestSealAndVerify(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	rep := &Report{Target: "https://bank.example", Persona: PersonaExternalAPT, Stopped: "completed"}
	if err := rep.Seal(context.Background(), attest.KeypairSigner{KP: kp}); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	pubHex := fmt.Sprintf("%x", kp.Public)
	if err := rep.VerifySeal(pubHex); err != nil {
		t.Fatalf("VerifySeal: %v", err)
	}
	// Any change after sealing breaks it.
	rep.Stopped = "first-pivot"
	if err := rep.VerifySeal(pubHex); err == nil {
		t.Fatal("a tampered report still verifies")
	}
	// A different key does not verify.
	other, _ := attest.GenerateKeypair()
	if err := rep.VerifySeal(fmt.Sprintf("%x", other.Public)); err == nil {
		t.Fatal("a foreign key verifies")
	}
}

func TestValidation(t *testing.T) {
	for name, cfg := range map[string]Config{
		"empty target":    {Persona: PersonaExternalAPT},
		"bad target":      {Target: "://x", Persona: PersonaExternalAPT},
		"bad persona":     {Target: "http://127.0.0.1:1", Persona: "script-kiddie"},
		"not allowlisted": {Target: "http://127.0.0.1:1", Persona: PersonaExternalAPT, AllowedHosts: []string{"bank.example"}},
	} {
		if _, err := Run(context.Background(), cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
