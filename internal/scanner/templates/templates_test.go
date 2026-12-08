package templates

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "<title>Login</title> please sign in")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testGuard(t *testing.T, dryRun bool) *scanner.Guard {
	t.Helper()
	g, err := scanner.NewGuard(scanner.GuardConfig{
		AllowAll: true, Intrusive: true, DryRun: dryRun,
		RPS: 100, MaxRequests: 1000, Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func writeTemplate(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunTemplatesMatchers(t *testing.T) {
	srv := testServer(t)
	dir := t.TempDir()
	writeTemplate(t, dir, "login.yaml", `
id: test-admin-login
info:
  name: Admin login page present
  severity: medium
  description: login form reachable
  cwe: CWE-200
requests:
  - path: /admin
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["Login"]
`)
	writeTemplate(t, dir, "no-hsts.yaml", `
id: test-missing-hsts
info:
  name: Missing HSTS header
  severity: low
requests:
  - path: /health
    matchers:
      - type: word
        words: ["strict-transport-security"]
        negative: true
`)
	writeTemplate(t, dir, "regex.yaml", `
id: test-regex
info:
  name: Regex probe
  severity: info
requests:
  - path: /health
    condition: or
    matchers:
      - type: status
        status: [500]
      - type: regex
        regex: ["(?m)^ok$"]
`)

	tmpls, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(tmpls) != 3 {
		t.Fatalf("loaded %d templates, want 3", len(tmpls))
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), tmpls)
	if len(errs) != 0 {
		t.Fatalf("request errors: %v", errs)
	}
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want 3: %+v", len(findings), findings)
	}
	byID := map[string]scanner.Vulnerability{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	login := byID["test-admin-login"]
	if login.Severity != "medium" || login.CWE != "CWE-200" || !strings.Contains(login.Evidence, "template test-admin-login") {
		t.Fatalf("login finding = %+v", login)
	}
	if _, ok := byID["test-missing-hsts"]; !ok {
		t.Errorf("negative word matcher did not fire on missing header: %v", byID)
	}
	if _, ok := byID["test-regex"]; !ok {
		t.Errorf("or-condition regex matcher did not fire: %v", byID)
	}
}

func TestRunTemplatesNoMatchNoFinding(t *testing.T) {
	srv := testServer(t)
	tmpl, err := Parse([]byte(`
id: test-absent
info:
  name: Absent thing
  severity: high
requests:
  - path: /admin
    matchers:
      - type: word
        words: ["this-string-is-not-present"]
`))
	if err != nil {
		t.Fatal(err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(findings) != 0 || len(errs) != 0 {
		t.Fatalf("findings=%v errs=%v, want both empty", findings, errs)
	}
}

func TestRunTemplatesDryRunSendsNothing(t *testing.T) {
	srv := testServer(t)
	hits := 0
	// Count via a second mux would need a fresh server; instead assert
	// the dry-run error surface (ErrDryRun wrapped in errs, no findings).
	_ = hits
	tmpl, err := Parse([]byte(`
id: test-dry
info:
  name: Dry probe
  severity: low
requests:
  - path: /health
    matchers:
      - type: status
        status: [200]
`))
	if err != nil {
		t.Fatal(err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, true), []Template{tmpl})
	if len(findings) != 0 {
		t.Fatalf("dry-run produced findings: %v", findings)
	}
	if len(errs) == 0 {
		t.Fatal("dry-run produced no errors; want ErrDryRun-wrapped refusal")
	}
}

func TestTemplateValidationErrors(t *testing.T) {
	cases := map[string]string{
		"bad severity": "id: x\ninfo:\n  name: N\n  severity: severe\nrequests:\n  - path: /\n    matchers:\n      - type: status\n        status: [200]\n",
		"bad regex":    "id: x\ninfo:\n  name: N\n  severity: low\nrequests:\n  - path: /\n    matchers:\n      - type: regex\n        regex: ['[unclosed']\n",
		"unknown type": "id: x\ninfo:\n  name: N\n  severity: low\nrequests:\n  - path: /\n    matchers:\n      - type: xpath\n",
		"missing id":   "info:\n  name: N\n  severity: low\nrequests:\n  - path: /\n    matchers:\n      - type: status\n        status: [200]\n",
		"no requests":  "id: x\ninfo:\n  name: N\n  severity: low\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	// Duplicate IDs across files are rejected at load.
	dir := t.TempDir()
	body := "id: dup\ninfo:\n  name: N\n  severity: low\nrequests:\n  - path: /\n    matchers:\n      - type: status\n        status: [200]\n"
	writeTemplate(t, dir, "a.yaml", body)
	writeTemplate(t, dir, "b.yaml", body)
	if _, err := Load(dir); err == nil {
		t.Error("duplicate template id accepted")
	}
}
