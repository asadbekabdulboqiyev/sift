package main

// cmd_templates_test.go — human output and JSON contract of `Sift templates`.
//
// The command runs in-process against a loopback httptest server with a
// throwaway SIFT_HOME, so these tests exercise the real flag parsing, gate,
// template runner and printer without touching the network outside the box.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

func tmplFinding(id, severity, title, url, evidence, poc string) scanner.Vulnerability {
	return scanner.Vulnerability{
		ID:       id,
		Title:    title,
		Severity: severity,
		URL:      url,
		Evidence: evidence,
		PoC:      poc,
	}
}

func TestTemplatesSummaryLine(t *testing.T) {
	cases := []struct {
		name     string
		findings []scanner.Vulnerability
		errCount int
		want     string
	}{
		{
			name: "empty",
			want: "  summary: 0 finding(s) (critical 0, high 0, medium 0, low 0, info 0)",
		},
		{
			name: "mixed severities and errors",
			findings: []scanner.Vulnerability{
				tmplFinding("a", "high", "A", "", "", ""),
				tmplFinding("b", "CRITICAL", "B", "", "", ""),
				tmplFinding("c", "low", "C", "", "", ""),
				tmplFinding("d", "info", "D", "", "", ""),
				tmplFinding("e", "bogus", "E", "", "", ""),
			},
			errCount: 2,
			want:     "  summary: 5 finding(s) (critical 1, high 1, medium 0, low 1, info 1, other 1); 2 error(s)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := templateSummaryLine(tc.findings, tc.errCount); got != tc.want {
				t.Errorf("templateSummaryLine() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTemplatesSortFindings(t *testing.T) {
	in := []scanner.Vulnerability{
		tmplFinding("zz-high", "high", "", "http://b", "", ""),
		tmplFinding("mm-low", "low", "", "http://a", "", ""),
		tmplFinding("bb-critical", "critical", "", "http://c", "", ""),
		tmplFinding("aa-critical", "critical", "", "http://d", "", ""),
		tmplFinding("aa-info", "info", "", "http://e", "", ""),
	}
	got := sortTemplateFindings(in)
	want := []string{"aa-critical", "bb-critical", "zz-high", "mm-low", "aa-info"}
	for i, id := range want {
		if got[i].ID != id {
			t.Fatalf("sorted[%d] = %q, want %q (full order %v)", i, got[i].ID, id, idsOf(got))
		}
	}
	// The input slice must be untouched: the JSON path keeps runner order.
	if in[0].ID != "zz-high" {
		t.Errorf("sortTemplateFindings mutated its input: in[0] = %q", in[0].ID)
	}
}

func idsOf(vs []scanner.Vulnerability) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.ID
	}
	return out
}

func TestTemplatesHumanOutput(t *testing.T) {
	result := templatesResult{
		Target:    "http://127.0.0.1:9",
		Templates: 3,
		Found:     2,
		Findings: []scanner.Vulnerability{
			tmplFinding("zz-high", "high", "Server Banner", "http://127.0.0.1:9/", "template zz-high: GET / matched (status 200)", "curl -X GET http://127.0.0.1:9/"),
			tmplFinding("aa-critical", "critical", "Exposed Admin", "http://127.0.0.1:9/admin", "template aa-critical: GET /admin matched (word \"admin\" present)", "curl -X GET http://127.0.0.1:9/admin"),
		},
		Errors: []string{"templates: err-template request 0: network unreachable"},
	}
	var buf bytes.Buffer
	printTemplatesHuman(&buf, result, "127.0.0.1", "")
	out := buf.String()

	wantLines := []string{
		"templates: http://127.0.0.1:9 (3 template(s))",
		"  summary: 2 finding(s) (critical 1, high 1, medium 0, low 0, info 0); 1 error(s)",
		"  scope:   127.0.0.1",
		"  error:   templates: err-template request 0: network unreachable",
		"  - [CRITICAL] aa-critical (Exposed Admin) http://127.0.0.1:9/admin",
		"      evidence: template aa-critical: GET /admin matched (word \"admin\" present)",
		"      poc:      curl -X GET http://127.0.0.1:9/admin",
		"  - [HIGH] zz-high (Server Banner) http://127.0.0.1:9/",
		"      evidence: template zz-high: GET / matched (status 200)",
		"      poc:      curl -X GET http://127.0.0.1:9/",
	}
	for _, line := range wantLines {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("human output missing line %q\n--- output ---\n%s", line, out)
		}
	}
	// Stable ordering: critical is printed before high even though the
	// runner returned high first.
	if strings.Index(out, "aa-critical") > strings.Index(out, "zz-high") {
		t.Errorf("findings not ordered by severity then id:\n%s", out)
	}
}

func TestTemplatesHumanEmpty(t *testing.T) {
	var buf bytes.Buffer
	printTemplatesHuman(&buf, templatesResult{Target: "http://127.0.0.1:9", Templates: 1}, "127.0.0.1", "")
	out := buf.String()
	if !strings.Contains(out, "  summary: 0 finding(s) (critical 0, high 0, medium 0, low 0, info 0)\n") {
		t.Errorf("missing empty summary line:\n%s", out)
	}
	if !strings.Contains(out, "  no templates matched\n") {
		t.Errorf("missing no-match notice:\n%s", out)
	}
}

// writeTemplate writes one YAML template into dir.
func writeTemplate(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatalf("write template %s: %v", name, err)
	}
}

// templatesFixture starts a loopback server and writes four templates: one
// critical and one high that match, one low that does not, and one that fails
// with an unresolved variable. File names deliberately disagree with severity
// so the human ordering is proven to come from the sorter, not load order.
func templatesFixture(t *testing.T) (target, dir string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			fmt.Fprint(w, "welcome admin")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	dir = t.TempDir()
	writeTemplate(t, dir, "01-high.yaml", `
id: zz-high
info:
  name: Server Banner
  severity: high
requests:
  - path: /admin
    matchers:
      - type: status
        status: [200]
`)
	writeTemplate(t, dir, "02-critical.yaml", `
id: aa-critical
info:
  name: Exposed Admin Panel
  severity: critical
requests:
  - path: /admin
    matchers:
      - type: word
        words: ["welcome admin"]
`)
	writeTemplate(t, dir, "03-low.yaml", `
id: mm-low
info:
  name: Missing Cache Header
  severity: low
requests:
  - path: /missing
    matchers:
      - type: word
        words: ["never-present"]
`)
	writeTemplate(t, dir, "04-error.yaml", `
id: err-template
info:
  name: Unresolved Variable
  severity: info
requests:
  - path: "{{nope}}"
    matchers:
      - type: status
        status: [200]
`)
	return srv.URL, dir
}

func templatesArgs(target, dir, home string, extra ...string) []string {
	args := []string{
		"templates",
		"--target", target,
		"--templates", dir,
		"--policy", filepath.Join(home, "authz.json"),
		"--audit-log", filepath.Join(home, "audit.jsonl"),
		"--allow-private",
	}
	return append(args, extra...)
}

func TestTemplatesCommandHuman(t *testing.T) {
	home := scanCLIHome(t)
	target, dir := templatesFixture(t)

	res := runCommandFn(t, cmdTemplates, templatesArgs(target, dir, home)...)
	if res.code != 0 {
		t.Fatalf("templates exit = %d, want 0 (stderr: %s)", res.code, res.stderr)
	}
	wantLines := []string{
		fmt.Sprintf("templates: %s (4 template(s))", target),
		"  summary: 2 finding(s) (critical 1, high 1, medium 0, low 0, info 0); 1 error(s)",
		"  scope:   127.0.0.1",
		"  error:   templates: err-template request 0: unresolved template variable in \"{{nope}}\"",
		fmt.Sprintf("  - [CRITICAL] aa-critical (Exposed Admin Panel) %s/admin", target),
		fmt.Sprintf("      poc:      curl -X GET %s/admin", target),
		fmt.Sprintf("  - [HIGH] zz-high (Server Banner) %s/admin", target),
	}
	for _, line := range wantLines {
		if !strings.Contains(res.stdout, line+"\n") {
			t.Errorf("stdout missing line %q\n--- stdout ---\n%s", line, res.stdout)
		}
	}
	if strings.Index(res.stdout, "aa-critical") > strings.Index(res.stdout, "zz-high") {
		t.Errorf("findings not ordered by severity then id:\n%s", res.stdout)
	}
}

func TestTemplatesCommandJSONShape(t *testing.T) {
	home := scanCLIHome(t)
	target, dir := templatesFixture(t)

	res := runCommandFn(t, cmdTemplates, templatesArgs(target, dir, home, "--json")...)
	if res.code != 0 {
		t.Fatalf("templates --json exit = %d, want 0 (stderr: %s)", res.code, res.stderr)
	}

	// Pin the top-level contract: exactly these keys, no more.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(res.stdout), &raw); err != nil {
		t.Fatalf("stdout is not a JSON object: %v\n%s", err, res.stdout)
	}
	wantKeys := map[string]bool{"target": true, "templates": true, "found": true, "findings": true, "errors": true, "started_at": true, "duration": true}
	if len(raw) != len(wantKeys) {
		t.Errorf("top-level keys = %v, want exactly %v", keysOf(raw), keysOf(wantKeys))
	}
	for k := range wantKeys {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing top-level key %q", k)
		}
	}

	var result templatesResult
	if err := json.Unmarshal([]byte(res.stdout), &result); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if result.Target != target || result.Templates != 4 || result.Found != 2 {
		t.Errorf("result = target %q templates %d found %d, want %q/4/2",
			result.Target, result.Templates, result.Found, target)
	}
	if result.StartedAt.IsZero() || result.Duration <= 0 {
		t.Errorf("started_at/duration not recorded: %v %v", result.StartedAt, result.Duration)
	}
	if len(result.Findings) != result.Found {
		t.Errorf("found = %d but findings has %d entries", result.Found, len(result.Findings))
	}
	if len(result.Errors) != 1 {
		t.Errorf("errors = %v, want 1 entry", result.Errors)
	}
	// JSON keeps the runner's order; only the human view sorts.
	if got := idsOf(result.Findings); len(got) != 2 || got[0] != "zz-high" || got[1] != "aa-critical" {
		t.Errorf("JSON finding order = %v, want runner order [zz-high aa-critical]", got)
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
