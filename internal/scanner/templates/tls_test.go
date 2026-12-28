package templates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A Nuclei ssl block lowers onto an ssl-protocol Request: the handshake
// produces a JSON response and flat DSL variables (expired, not_after,
// tls_version, ...) that matchers and extractors share.
func TestNucleiSSLBlockRuns(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: ssl-cert-probe
info:
  name: TLS certificate probe
  severity: info
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: dsl
        dsl:
          - "expired == false"
`))
	if err != nil {
		t.Fatalf("Parse ssl template: %v", err)
	}
	if len(tmpl.Requests) != 1 || tmpl.Requests[0].Protocol != "ssl" {
		t.Fatalf("lowered requests = %+v, want one ssl request", tmpl.Requests)
	}
	// The extractors are declared through the compat layer only when
	// present; add them by parsing a second template to keep this one
	// focused on matcher variables.
	tmplWithExtractors, err := Parse([]byte(`
id: ssl-cert-probe-extract
info:
  name: TLS certificate extractors
  severity: info
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: dsl
        dsl:
          - "ver != '' && contains(notafter, 'T')"
    extractors:
      - type: json
        name: ver
        json: [".tls_version"]
      - type: kval
        name: notafter
        kval: ["not_after"]
`))
	if err != nil {
		t.Fatalf("Parse ssl extractor template: %v", err)
	}

	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl, tmplWithExtractors})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
}

func TestTLSVersionMapping(t *testing.T) {
	for _, name := range []string{"ssl30", "tls10", "tls11", "tls12", "tls13"} {
		v, ok := tlsVersionValue(name)
		if !ok {
			t.Fatalf("%s not mapped", name)
		}
		if got := tlsVersionName(v); got != name {
			t.Errorf("roundtrip %s = %s", name, got)
		}
	}
	if _, ok := tlsVersionValue("tls99"); ok {
		t.Error("tls99 should not map")
	}
	if v, ok := tlsVersionValue(""); !ok || v != 0 {
		t.Errorf("empty version = %v,%v want 0,true", v, ok)
	}
}
