package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func writeAuditPolicy(t *testing.T, home string, pattern string) {
	t.Helper()
	policyPath := filepath.Join(home, "authz.json")
	pol := authz.DefaultPolicy()
	pol.Rules = append(pol.Rules, authz.Rule{Pattern: pattern, Approver: "test", Ticket: "T-1", Reason: "audit test"})
	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAuditAutopilot_EmitsBundle(t *testing.T) {
	home := scanCLIHome(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()

	writeAuditPolicy(t, home, "127.0.0.1")

	outDir := filepath.Join(home, "out")
	summary, err := runAuditAutopilot(auditAutopilotOptions{
		target:            srv.URL,
		authorized:        "T-1",
		outDir:            outDir,
		timeout:           15 * time.Second,
		argv:              []string{"sift", "audit", srv.URL, "--authorized", "T-1"},
		complianceProfile: "pci-dss",
	}, gateOptions{policyPath: filepath.Join(home, "authz.json"), auditPath: filepath.Join(home, "audit.jsonl"), authorized: "T-1", adminBypass: func() bool { return false }})
	if err != nil {
		t.Fatalf("runAuditAutopilot: %v", err)
	}
	if summary.Grade == "" {
		t.Fatalf("expected non-empty grade")
	}
	if summary.Certificate == "" || summary.PDF == "" || summary.VC == "" {
		t.Fatalf("missing bundle paths: %+v", summary)
	}
	for _, p := range []string{summary.Certificate, summary.PDF, summary.VC} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected file %s: %v", p, err)
		}
	}

	raw, err := os.ReadFile(summary.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := certificate.VerifyBytes(raw)
	if err != nil {
		t.Fatalf("VerifyBytes: %v", err)
	}
	if cert.Version != certificate.VersionV6 {
		t.Fatalf("version=%s want %s", cert.Version, certificate.VersionV6)
	}
	if cert.Assessment.Target != srv.URL {
		t.Fatalf("target=%q", cert.Assessment.Target)
	}
	// The --compliance-profile matrix must reach the signed assessment.
	if len(cert.Assessment.Compliance) == 0 {
		t.Fatal("compliance matrix missing from the signed assessment")
	}
	var sawMasking bool
	for _, r := range cert.Assessment.Compliance {
		if r.Framework == "PCI-DSS v4.0" && r.ID == "3.4.1" {
			sawMasking = true
		}
	}
	if !sawMasking {
		t.Fatalf("PCI-DSS 3.4.1 missing from %+v", cert.Assessment.Compliance)
	}
	if len(summary.Compliance) != len(cert.Assessment.Compliance) {
		t.Fatalf("summary matrix (%d rows) differs from the signed one (%d rows)", len(summary.Compliance), len(cert.Assessment.Compliance))
	}

	pdf, err := os.ReadFile(summary.PDF)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(pdf), "%PDF") {
		t.Fatalf("pdf missing header")
	}

	vcRaw, err := os.ReadFile(summary.VC)
	if err != nil {
		t.Fatal(err)
	}
	var vc map[string]any
	if err := json.Unmarshal(vcRaw, &vc); err != nil {
		t.Fatalf("vc json: %v", err)
	}
	if _, ok := vc["@context"]; !ok {
		t.Fatalf("vc missing @context")
	}
	if _, ok := vc["type"]; !ok {
		t.Fatalf("vc missing type")
	}
	if hits.Load() == 0 {
		t.Fatalf("expected target to be probed")
	}
}

func TestAuditAutopilot_RefusedBeforeTraffic(t *testing.T) {
	home := scanCLIHome(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	// No policy/rule => pentest must be denied.
	_, err := runAuditAutopilot(auditAutopilotOptions{
		target:     srv.URL,
		authorized: "",
		outDir:     filepath.Join(home, "out"),
		timeout:    5 * time.Second,
		argv:       []string{"sift", "audit", srv.URL},
	}, gateOptions{policyPath: filepath.Join(home, "authz.json"), auditPath: filepath.Join(home, "audit.jsonl"), adminBypass: func() bool { return false }})
	if err == nil {
		t.Fatalf("expected authorization error")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "authoriz") && !strings.Contains(strings.ToLower(err.Error()), "denied") {
		t.Fatalf("unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected no traffic before authorization, got %d hits", hits.Load())
	}
}

func TestAuditAutopilot_RejectsUnknownComplianceProfile(t *testing.T) {
	home := scanCLIHome(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	_, err := runAuditAutopilot(auditAutopilotOptions{
		target:            srv.URL,
		outDir:            filepath.Join(home, "out"),
		timeout:           5 * time.Second,
		complianceProfile: "nope",
		argv:              []string{"sift", "audit", srv.URL},
	}, gateOptions{policyPath: filepath.Join(home, "authz.json"), auditPath: filepath.Join(home, "audit.jsonl"), adminBypass: func() bool { return false }})
	if err == nil || !strings.Contains(err.Error(), "compliance profile") {
		t.Fatalf("expected a compliance profile error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected no traffic for an invalid profile, got %d hits", hits.Load())
	}
}

// TestAuditAutopilot_MultiProfileMatrix: a comma-separated list signs one
// certificate covering every requested framework, case-insensitively and
// without duplicates.
func TestAuditAutopilot_MultiProfileMatrix(t *testing.T) {
	home := scanCLIHome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	writeAuditPolicy(t, home, "127.0.0.1")

	summary, err := runAuditAutopilot(auditAutopilotOptions{
		target:            srv.URL,
		authorized:        "T-1",
		outDir:            filepath.Join(home, "out"),
		timeout:           15 * time.Second,
		argv:              []string{"sift", "audit", srv.URL, "--authorized", "T-1"},
		complianceProfile: "PCI-DSS, dora ,pci-dss",
	}, gateOptions{policyPath: filepath.Join(home, "authz.json"), auditPath: filepath.Join(home, "audit.jsonl"), authorized: "T-1", adminBypass: func() bool { return false }})
	if err != nil {
		t.Fatalf("runAuditAutopilot: %v", err)
	}
	frameworks := map[string]int{}
	for _, r := range summary.Compliance {
		frameworks[r.Framework]++
	}
	if frameworks["PCI-DSS v4.0"] != 8 {
		t.Errorf("PCI-DSS rows = %d, want 8 (repeated profile mapped once): %v", frameworks["PCI-DSS v4.0"], frameworks)
	}
	if frameworks["DORA (EU 2022/2554)"] != 11 {
		t.Errorf("DORA rows = %d, want 11: %v", frameworks["DORA (EU 2022/2554)"], frameworks)
	}
}
