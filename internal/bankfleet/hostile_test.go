package bankfleet

import (
	"context"
	"encoding/json"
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

func TestAuditConcurrentCancelledMidFlight(t *testing.T) {
	// Slow handler to keep requests in-flight so cancellation has something to hit.
	var hits atomic.Int64
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// Sleep in small increments so handler returns promptly on close.
		for i := 0; i < 50; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer slow.Close()

	reg := []Service{
		{ID: "s1", Name: "S1", Endpoint: slow.URL + "/1"},
		{ID: "s2", Name: "S2", Endpoint: slow.URL + "/2"},
		{ID: "s3", Name: "S3", Endpoint: slow.URL + "/3"},
		{ID: "s4", Name: "S4", Endpoint: slow.URL + "/4"},
	}

	const goroutines = 20
	var wg sync.WaitGroup
	errCh := make(chan string, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			// Cancel some mid-flight, let some complete.
			if i%2 == 0 {
				go func() {
					// Cancel after a small deterministic delay-less yield: use a timer.
					time.Sleep(5 * time.Millisecond)
					cancel()
				}()
			} else {
				defer cancel()
			}
			sum := Audit(ctx, slow.Client(), reg)
			// Invariant: results are well-formed regardless of cancellation.
			if sum.StartedAt == "" || sum.FinishedAt == "" {
				errCh <- "missing timestamps"
				return
			}
			if len(sum.Results) > len(reg) {
				errCh <- "more results than services"
				return
			}
			seen := map[string]bool{}
			for _, r := range sum.Results {
				if r.ServiceID == "" || r.Name == "" {
					errCh <- "empty identity in result"
					return
				}
				if seen[r.ServiceID] {
					errCh <- "duplicate result id: " + r.ServiceID
					return
				}
				seen[r.ServiceID] = true
				// Grade must be one of known set or empty (unknown).
				switch r.Grade {
				case "", "A", "B", "C", "D", "F":
				default:
					errCh <- "unexpected grade: " + r.Grade
					return
				}
				// If unreachable due to cancel, error must be set and grade empty.
				if !r.Reachable {
					if r.Error == "" {
						errCh <- "unreachable but no error for " + r.ServiceID
						return
					}
					if r.Grade != "" {
						errCh <- "unreachable but fabricated grade for " + r.ServiceID + ": " + r.Grade
						return
					}
					if r.DLPMatches != 0 {
						errCh <- "unreachable but has DLP matches"
						return
					}
				}
			}
			// Audited count must match reachable results.
			reachable := 0
			for _, r := range sum.Results {
				if r.Reachable {
					reachable++
				}
			}
			if sum.Audited != reachable {
				errCh <- "audited count mismatch"
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}

	if hits.Load() == 0 {
		t.Fatal("slow server never hit; test did not exercise audit")
	}
}

func TestLoadRegistryMalformedTruncatedJSON(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"truncated_object", `[{"id":"x","name":"X"`},
		{"truncated_array", `[{"id":"x","name":"X"},`},
		{"not_array", `{"id":"x"}`},
		{"garbage", `hello`},
		{"invalid_utf8_prefix", "\xff\xfe["},
		{"truncated_string", `[{"id":"x","name":"X\`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			reg, err := LoadRegistry(path)
			if err == nil {
				t.Fatalf("expected error for %s, got reg len=%d", tc.name, len(reg))
			}
			// Must not return a partial/merged registry on parse error.
			if reg != nil {
				t.Fatalf("expected nil registry on error, got len=%d", len(reg))
			}
		})
	}

	// A valid but oddly shaped entry: unknown id is appended, missing endpoint ok.
	path := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(path, []byte(`[{"id":"custom","name":"Custom","kind":"k","endpoint":"http://127.0.0.1:1"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadRegistry(path)
	if err != nil {
		t.Fatalf("valid registry: %v", err)
	}
	found := false
	for _, s := range reg {
		if s.ID == "custom" {
			found = true
			if s.Endpoint != "http://127.0.0.1:1" {
				t.Fatalf("endpoint=%q", s.Endpoint)
			}
		}
	}
	if !found {
		t.Fatal("custom service not appended")
	}
}

func TestUnknownValuesRenderDashNeverFabricatedPass(t *testing.T) {
	reg := []Service{
		{ID: "unknown-no-endpoint", Name: "Unknown"},
		{ID: "has-endpoint", Name: "Has", Endpoint: "http://127.0.0.1:9/health"},
	}

	// No signals at all: unknown/never-assessed must render "-".
	rows := Evaluate(reg, Signals{})
	byID := map[string]Posture{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if byID["unknown-no-endpoint"].Grade != "-" {
		t.Fatalf("unconfigured grade=%q want '-'", byID["unknown-no-endpoint"].Grade)
	}
	if byID["unknown-no-endpoint"].Status != "UNCONFIGURED" {
		t.Fatalf("unconfigured status=%q", byID["unknown-no-endpoint"].Status)
	}
	if byID["has-endpoint"].Grade != "-" {
		t.Fatalf("endpoint-but-never-assessed grade=%q want '-'", byID["has-endpoint"].Grade)
	}

	// Audit result with empty grade (e.g. unreachable / unknown) must not become pass.
	sig := Signals{
		AuditResults: map[string]AuditResult{
			"has-endpoint": {ServiceID: "has-endpoint", Reachable: false, Grade: "", Error: "unreachable: boom"},
		},
	}
	rows = Evaluate(reg, sig)
	byID = map[string]Posture{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if byID["has-endpoint"].Grade != "-" {
		t.Fatalf("unreachable fabricated grade=%q want '-'", byID["has-endpoint"].Grade)
	}
	// Must not claim CLEAN when not reachable.
	if byID["has-endpoint"].DLP == "CLEAN" {
		t.Fatalf("unreachable service marked CLEAN: %+v", byID["has-endpoint"])
	}

	// Unknown grade string from a certificate should be surfaced as-is trimmed, not "A".
	sig2 := Signals{Certificates: []CertificateSignal{{Target: "http://127.0.0.1:9/health", Grade: "???", Status: "VALID"}}}
	rows = Evaluate(reg, sig2)
	byID = map[string]Posture{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	// The code trims; "???" is not a known pass. It should not be converted to A,
	// but it also must not be silently turned into "-". The real invariant is:
	// never fabricate a passing grade. "???" is not a pass.
	if byID["has-endpoint"].Grade == "A" {
		t.Fatalf("fabricated pass grade from unknown cert grade: %+v", byID["has-endpoint"])
	}

	// Empty cert grade renders as "-".
	sig3 := Signals{Certificates: []CertificateSignal{{Target: "http://127.0.0.1:9/health", Grade: "", Status: "VALID"}}}
	rows = Evaluate(reg, sig3)
	byID = map[string]Posture{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if byID["has-endpoint"].Grade != "-" {
		t.Fatalf("empty cert grade=%q want '-'", byID["has-endpoint"].Grade)
	}
}

func TestAuditUnreachableServices(t *testing.T) {
	// A port that refuses / is unreachable. Use localhost port 1 (privileged, will refuse) or a closed server.
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close() // now unreachable

	reg := []Service{
		{ID: "down", Name: "Down", Endpoint: closedURL},
		{ID: "bad-url", Name: "BadURL", Endpoint: "http://127.0.0.1:1"},
		{ID: "missing", Name: "Missing"},
	}

	sum := Audit(context.Background(), &http.Client{Timeout: 500 * time.Millisecond}, reg)
	if sum.Audited != 0 {
		t.Fatalf("audited=%d want 0 (all unreachable/unconfigured)", sum.Audited)
	}
	if sum.Skipped != 1 {
		t.Fatalf("skipped=%d want 1", sum.Skipped)
	}
	if len(sum.Results) != 2 {
		t.Fatalf("results=%d want 2", len(sum.Results))
	}
	for _, r := range sum.Results {
		if r.Reachable {
			t.Fatalf("expected unreachable: %+v", r)
		}
		if r.Grade != "" {
			t.Fatalf("fabricated grade for unreachable service: %+v", r)
		}
		if r.Error == "" {
			t.Fatalf("missing error for unreachable service: %+v", r)
		}
		if r.DLPMatches != 0 || len(r.DLPKinds) != 0 {
			t.Fatalf("DLP findings on unreachable service: %+v", r)
		}
	}

	// Posture must show '-' not a pass.
	rows := Evaluate(reg, Signals{AuditResults: resultsByID(sum.Results)})
	for _, row := range rows {
		if row.ID == "missing" {
			continue
		}
		if row.Grade != "-" {
			t.Fatalf("row %s grade=%q want '-': %+v", row.ID, row.Grade, row)
		}
		if row.DLP == "CLEAN" {
			t.Fatalf("row %s marked CLEAN despite unreachable: %+v", row.ID, row)
		}
	}
}

func TestAuditCancelledContextReportsUnreachableNoFabricatedPass(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer slow.Close()

	reg := []Service{{ID: "slow", Name: "Slow", Endpoint: slow.URL}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before audit

	sum := Audit(ctx, slow.Client(), reg)
	if len(sum.Results) != 1 {
		t.Fatalf("results=%d", len(sum.Results))
	}
	r := sum.Results[0]
	if r.Reachable {
		t.Fatalf("cancelled context should not yield reachable result: %+v", r)
	}
	if r.Grade != "" {
		t.Fatalf("fabricated grade on cancelled audit: %+v", r)
	}
	if r.Error == "" {
		t.Fatalf("missing error on cancelled audit: %+v", r)
	}

	rows := Evaluate(reg, Signals{AuditResults: map[string]AuditResult{r.ServiceID: r}})
	if rows[0].Grade != "-" {
		t.Fatalf("grade=%q want '-'", rows[0].Grade)
	}
	if rows[0].DLP == "CLEAN" {
		t.Fatalf("cancelled/unreachable marked CLEAN")
	}
}

func resultsByID(res []AuditResult) map[string]AuditResult {
	out := make(map[string]AuditResult, len(res))
	for _, r := range res {
		out[r.ServiceID] = r
	}
	return out
}

// Guard against data races in Evaluate when called concurrently (pure function but map reads).
func TestEvaluateConcurrent(t *testing.T) {
	reg := DefaultRegistry()
	for i := range reg {
		reg[i].Endpoint = "http://127.0.0.1:8080/" + reg[i].ID
	}
	sig := Signals{
		ShieldRunning:  true,
		ShieldMode:     "inline",
		ShieldPolicies: 8,
		Certificates: []CertificateSignal{
			{Target: "http://127.0.0.1:8080/transfers", Grade: "B", Status: "VALID", SignedAt: "2026-12-19T10:00:00Z"},
		},
		AuditResults: map[string]AuditResult{
			"transfers": {ServiceID: "transfers", Reachable: true, Grade: "A"},
		},
		DLPMatches: map[string]int{"transfers": 0},
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows := Evaluate(reg, sig)
			if len(rows) != len(reg) {
				t.Errorf("rows=%d", len(rows))
			}
			for _, row := range rows {
				if row.Grade == "" {
					t.Errorf("empty grade for %s", row.ID)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadRegistryUnknownValuesNotPass(t *testing.T) {
	// A registry entry with unknown/missing fields should not crash and should
	// not produce a "pass" posture.
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet.json")
	body := `[{"id":"weird","name":"","kind":"","endpoint":""},{"id":"","name":"noid"}]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := Evaluate(reg, Signals{})
	for _, r := range rows {
		// No service should be fabricated as a passing/clean assessed one.
		if r.Grade == "A" && r.Evidence == "" {
			t.Fatalf("fabricated clean pass with no evidence: %+v", r)
		}
	}
	_ = strings.TrimSpace // keep import used if edited
}
