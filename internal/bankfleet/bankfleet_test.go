package bankfleet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultRegistryIsAStableCopy(t *testing.T) {
	reg := DefaultRegistry()
	if len(reg) != 5 {
		t.Fatalf("default fleet has %d services, want 5", len(reg))
	}
	wantIDs := []string{"auth-gateway", "card-iso8583", "mobile-graphql", "transfers", "openbanking-fapi"}
	for i, id := range wantIDs {
		if reg[i].ID != id {
			t.Fatalf("service %d = %q, want %q", i, reg[i].ID, id)
		}
	}
	reg[0].Name = "mutated"
	if DefaultRegistry()[0].Name == "mutated" {
		t.Fatal("DefaultRegistry shares its backing array")
	}
}

func TestLoadRegistryMergesEndpoints(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet.json")
	body := `[{"id":"transfers","endpoint":"http://127.0.0.1:9001/health"},{"id":"vault","name":"Vault","kind":"storage","endpoint":"http://127.0.0.1:9002"}]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg) != 6 {
		t.Fatalf("registry has %d services, want 6", len(reg))
	}
	byID := map[string]Service{}
	for _, s := range reg {
		byID[s.ID] = s
	}
	if byID["transfers"].Endpoint != "http://127.0.0.1:9001/health" {
		t.Fatalf("transfers endpoint = %q", byID["transfers"].Endpoint)
	}
	if byID["vault"].Name != "Vault" {
		t.Fatalf("appended service = %+v", byID["vault"])
	}
	// A missing file is not an error.
	if reg, err := LoadRegistry(filepath.Join(dir, "absent.json")); err != nil || len(reg) != 5 {
		t.Fatalf("missing registry: len=%d err=%v", len(reg), err)
	}
	// A malformed file is.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistry(path); err == nil {
		t.Fatal("a malformed registry was accepted")
	}
}

func TestEvaluateUnconfigured(t *testing.T) {
	rows := Evaluate(DefaultRegistry(), Signals{})
	if len(rows) != 5 {
		t.Fatalf("rows = %d", len(rows))
	}
	for _, r := range rows {
		if r.Grade != "-" || r.Status != "UNCONFIGURED" || r.DLP != "ARMED" || r.Shield != "STANDBY" {
			t.Fatalf("row = %+v", r)
		}
	}
}

func TestEvaluateShieldAndCertificate(t *testing.T) {
	reg := DefaultRegistry()
	reg[0].Endpoint = "http://127.0.0.1:8080/health"
	sig := Signals{
		ShieldRunning:  true,
		ShieldMode:     "inline",
		ShieldPolicies: 8,
		Certificates: []CertificateSignal{
			{Target: "http://127.0.0.1:8080", Grade: "B", Status: "VALID", SignedAt: "2026-12-19T10:00:00Z"},
		},
	}
	rows := Evaluate(reg, sig)
	if !strings.Contains(rows[0].Shield, "ACTIVE") || !strings.Contains(rows[0].Shield, "8 policies") {
		t.Fatalf("shield = %q", rows[0].Shield)
	}
	if rows[0].Grade != "B" || rows[0].Status != "READY" {
		t.Fatalf("row = %+v", rows[0])
	}
	if !strings.Contains(rows[0].Evidence, "certificate") {
		t.Fatalf("evidence = %q", rows[0].Evidence)
	}
	// A revoked certificate degrades the service.
	sig.Certificates[0].Status = "REVOKED"
	if rows := Evaluate(reg, sig); rows[0].Status != "DEGRADED" {
		t.Fatalf("revoked cert status = %q", rows[0].Status)
	}
}

func TestEvaluateAuditResults(t *testing.T) {
	reg := DefaultRegistry()
	sig := Signals{
		AuditResults: map[string]AuditResult{
			"transfers":    {ServiceID: "transfers", Reachable: true, Grade: "F"},
			"auth-gateway": {ServiceID: "auth-gateway", Reachable: true, Grade: "A"},
		},
		DLPMatches: map[string]int{"transfers": 2},
	}
	rows := Evaluate(reg, sig)
	byID := map[string]Posture{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if byID["transfers"].DLP != "FINDINGS" || byID["transfers"].Status != "DEGRADED" {
		t.Fatalf("transfers = %+v", byID["transfers"])
	}
	if byID["auth-gateway"].DLP != "CLEAN" || byID["auth-gateway"].Grade != "A" {
		t.Fatalf("auth = %+v", byID["auth-gateway"])
	}
}

func TestGradeFor(t *testing.T) {
	cases := []struct {
		want  string
		kinds []string
	}{
		{"A", nil},
		{"F", []string{"pan"}},
		{"F", []string{"pinfl"}},
		{"C", []string{"iban"}},
	}
	for _, c := range cases {
		if got := GradeFor(c.kinds); got != c.want {
			t.Fatalf("GradeFor(%v) = %q, want %q", c.kinds, got, c.want)
		}
	}
}

func TestAuditIsReadOnlyAndScansBodies(t *testing.T) {
	leak := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("audit sent %s, want GET", r.Method)
		}
		_, _ = w.Write([]byte(`{"card":"8600 1234 5678 9012","holder":"x"}`))
	}))
	defer leak.Close()
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer clean.Close()

	reg := []Service{
		{ID: "leaky", Name: "Leaky", Endpoint: leak.URL},
		{ID: "clean", Name: "Clean", Endpoint: clean.URL},
		{ID: "unconfigured", Name: "None"},
	}
	sum := Audit(context.Background(), nil, reg)
	if sum.Audited != 2 || sum.Skipped != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	byID := map[string]AuditResult{}
	for _, r := range sum.Results {
		byID[r.ServiceID] = r
	}
	if byID["leaky"].Grade != "F" || byID["leaky"].DLPMatches != 1 || byID["leaky"].DLPKinds[0] != "pan" {
		t.Fatalf("leaky = %+v", byID["leaky"])
	}
	if byID["clean"].Grade != "A" || byID["clean"].DLPMatches != 0 {
		t.Fatalf("clean = %+v", byID["clean"])
	}
}
