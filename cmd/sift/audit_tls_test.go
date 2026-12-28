package main

// audit_tls_test.go - the opt-in TLS stage of `sift audit <url>`: the flag
// changes nothing by default, and a probe against a real TLS listener reports
// prefixed findings with a CWE instead of silently passing.

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditTLSEnabled(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		{"https://bank.example/api", true},
		{"HTTPS://bank.example", true},
		{"http://bank.example", false},
		{"bank.example:443", true},
		{"bank.example:8443", false},
		{"not a url at all:::", false},
	}
	for _, c := range cases {
		if got := auditTLSEnabled(c.target); got != c.want {
			t.Errorf("auditTLSEnabled(%q) = %v, want %v", c.target, got, c.want)
		}
	}
}

func TestAuditTLSStageReportsCertificateWeaknesses(t *testing.T) {
	srv := httptest.NewTLSServer(nil) // its certificate is self-signed: real issues to report
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	findings, ran := runAuditTLS(ctx, srv.URL, nil)
	if !ran {
		t.Fatal("the TLS stage did not run against a live TLS listener")
	}
	if len(findings) == 0 {
		t.Fatal("an untrusted self-signed listener produced no finding")
	}
	known := false
	for _, f := range findings {
		if !strings.HasPrefix(f.ID, "TLS-") {
			t.Errorf("finding %q has no TLS- prefix", f.ID)
		}
		if !strings.HasPrefix(f.CWE, "CWE-") {
			t.Errorf("finding %q has no CWE: %q", f.ID, f.CWE)
		}
		if f.Category != "tls" {
			t.Errorf("finding %q category = %q, want tls", f.ID, f.Category)
		}
		if f.Severity == "info" {
			t.Errorf("finding %q is informational; TLS issues must not be dismissed by the matrices", f.ID)
		}
		if f.ID == "TLS-UNTRUSTED-CHAIN" || f.ID == "TLS-SELF-SIGNED" {
			known = true
		}
	}
	if !known {
		t.Fatalf("no untrusted-chain or self-signed finding: %+v", findings)
	}
}

func TestAuditTLSStageSkipsUnreachableTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A closed port on loopback: nothing was measured, so the stage must not
	// report a clean pass.
	if _, ran := runAuditTLS(ctx, "https://127.0.0.1:1", nil); ran {
		t.Fatal("the TLS stage ran against a closed port")
	}
}
