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

	tmpls, _, err := Load(dir)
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

// Header-dump keys use canonical casing ("Content-Security-Policy"), so a
// lowercase word only matches when the matcher opts into case-insensitive
// comparison. Without the flag a negated "missing header" matcher fires on
// healthy targets — the exact false positive the bundled corpus used to
// ship before this option existed.
func TestRunTemplatesCaseInsensitive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Server", "Apache/2.4.1")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	parse := func(id, body string) Template {
		t.Helper()
		tmpl, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return tmpl
	}
	ciNegative := parse("ci", `
id: test-ci-missing-csp
info: {name: CI missing CSP, severity: low}
requests:
  - path: /
    matchers:
      - type: word
        words: ["content-security-policy"]
        negative: true
        case-insensitive: true
`)
	sensitiveNegative := parse("sensitive", `
id: test-sensitive-missing-csp
info: {name: Sensitive missing CSP, severity: low}
requests:
  - path: /
    matchers:
      - type: word
        words: ["content-security-policy"]
        negative: true
`)
	ciRegex := parse("ci-regex", `
id: test-ci-server-regex
info: {name: CI server regex, severity: info}
requests:
  - path: /
    matchers:
      - type: regex
        regex: ["server:\\s+apache/"]
        case-insensitive: true
`)

	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{ciNegative, sensitiveNegative, ciRegex})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	byID := map[string]bool{}
	for _, f := range findings {
		byID[f.ID] = true
	}
	if byID["test-ci-missing-csp"] {
		t.Error("case-insensitive negated matcher fired on a present CSP header (false positive)")
	}
	if !byID["test-sensitive-missing-csp"] {
		t.Error("case-sensitive negated matcher did not fire; default semantics changed unexpectedly")
	}
	if !byID["test-ci-server-regex"] {
		t.Error("case-insensitive regex matcher did not fire on Server: Apache header")
	}
}

// Nuclei-parity part/size matchers: size measures the selected part
// (body by default), and part scopes word matching to headers or body
// instead of the combined haystack.
func TestRunTemplatesSizeAndPart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Probe", "hello")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok-body") // 7 bytes
	}))
	defer srv.Close()

	parse := func(body string) Template {
		t.Helper()
		tmpl, err := Parse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return tmpl
	}
	sizeBody := parse(`
id: test-size-body
info: {name: Size body, severity: low}
requests:
  - path: /
    matchers:
      - type: size
        size: [7]
      - type: word
        words: ["ok-body"]
        part: body
`)
	headerWord := parse(`
id: test-part-header
info: {name: Part header, severity: low}
requests:
  - path: /
    matchers:
      - type: word
        words: ["x-probe"]
        part: header
        case-insensitive: true
`)
	bodyWordMissesHeader := parse(`
id: test-part-body-miss
info: {name: Part body miss, severity: low}
requests:
  - path: /
    matchers:
      - type: word
        words: ["x-probe"]
        part: body
        case-insensitive: true
`)
	wrongSize := parse(`
id: test-size-miss
info: {name: Size miss, severity: low}
requests:
  - path: /
    matchers:
      - type: size
        size: [8]
`)

	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{sizeBody, headerWord, bodyWordMissesHeader, wrongSize})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	byID := map[string]bool{}
	for _, f := range findings {
		byID[f.ID] = true
	}
	if !byID["test-size-body"] {
		t.Error("size+part:body template did not fire on 7-byte body")
	}
	if !byID["test-part-header"] {
		t.Error("part:header word matcher did not fire on X-Probe header")
	}
	if byID["test-part-body-miss"] {
		t.Error("part:body word matcher fired on a header-only word (part ignored?)")
	}
	if byID["test-size-miss"] {
		t.Error("size matcher fired on wrong size")
	}
}

func TestRunTemplatesExtractorChaining(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "go to next=/secret-area now")
	})
	mux.HandleFunc("/secret-area", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "secret-ok")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: test-chain
info:
  name: Chained probe
  severity: high
requests:
  - path: /start
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: regex
        name: next
        regex: "next=(/\\S+)"
  - path: "{{next}}"
    matchers:
      - type: word
        words: ["secret-ok"]
`))
	if err != nil {
		t.Fatal(err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	// Both requests match (status on /start, word on the chained path).
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
	last := findings[len(findings)-1]
	if !strings.HasSuffix(last.URL, "/secret-area") {
		t.Fatalf("chained finding URL = %q, want suffix /secret-area (extractor substitution failed)", last.URL)
	}
}

func TestRunTemplatesUnresolvedVariable(t *testing.T) {
	srv := testServer(t)
	tmpl, err := Parse([]byte(`
id: test-unresolved
info:
  name: Unresolved probe
  severity: low
requests:
  - path: "{{missing}}"
    matchers:
      - type: status
        status: [200]
`))
	if err != nil {
		t.Fatal(err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(findings) != 0 {
		t.Fatalf("findings = %v, want none", findings)
	}
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "unresolved") {
		t.Fatalf("errs = %v, want unresolved-variable error", errs)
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
	if _, _, err := Load(dir); err == nil {
		t.Error("duplicate template id accepted")
	}
}
