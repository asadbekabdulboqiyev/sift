package templates

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Nuclei-format documents (http: blocks, path lists, {{BaseURL}},
// matchers-condition, binary matchers, regex-list extractors) lower onto
// the native model and execute through the same runner/gate.
func TestParseAndRunNucleiCompat(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "token=abc123 ok")
	})
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "nope")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: nuclei-compat-test
info:
  name: Compat probe
  author: someone
  severity: medium
  tags: "a,b"
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
      - "/x"
    matchers-condition: or
    matchers:
      - type: binary
        binary: ["6f6b"]
      - type: status
        status: [500]
    extractors:
      - type: regex
        name: tok
        regex: ["token=([a-z0-9]+)"]
        group: 1
`))
	if err != nil {
		t.Fatalf("Parse nuclei document: %v", err)
	}
	if len(tmpl.Requests) != 2 {
		t.Fatalf("expanded requests = %d, want 2 (one per path)", len(tmpl.Requests))
	}
	if tmpl.Requests[0].Condition != "or" {
		t.Fatalf("condition = %q, want or (from matchers-condition)", tmpl.Requests[0].Condition)
	}
	if len(tmpl.Info.Tags) != 2 || tmpl.Info.Tags[0] != "a" || tmpl.Info.Tags[1] != "b" {
		t.Fatalf("tags = %v, want [a b] (comma scalar split)", tmpl.Info.Tags)
	}

	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (binary ok on /health only): %+v", len(findings), findings)
	}
	if !strings.HasSuffix(findings[0].URL, "/health") {
		t.Fatalf("finding URL = %q, want /health ({{BaseURL}} substitution failed)", findings[0].URL)
	}
}

// The strict native path still rejects unknown fields in native-format
// documents: the compat fallback must not weaken typo detection there.
func TestParseStrictStillRejectsUnknownNativeField(t *testing.T) {
	_, err := Parse([]byte(`
id: strict-test
info: {name: Strict, severity: low}
bogus-field: true
requests:
  - path: /
    matchers:
      - type: status
        status: [200]
`))
	if err == nil {
		t.Fatal("native template with unknown top-level field was accepted")
	}
}

// A DSL matcher (unsupported) must fail validation loudly, not silently
// degrade into a pass-through.
func TestParseRejectsDSLMatcher(t *testing.T) {
	_, err := Parse([]byte(`
id: dsl-test
info: {name: DSL, severity: low}
requests:
  - path: /
    matchers:
      - type: dsl
        dsl: ["status_code == 200"]
`))
	if err == nil {
		t.Fatal("dsl matcher was accepted; want a clear unsupported-type error")
	}
}
