package templates

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// DSL expressions evaluate over the response environment: status,
// body/header content, extractor variables, and numeric logic.
func TestRunTemplatesDSL(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.1")
		fmt.Fprint(w, `{"token":"abc123","version":"1.2.3"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: dsl-test
info: {name: DSL probe, severity: medium}
requests:
  - path: /health
    extractors:
      - type: json
        name: tok
        json: [".token"]
      - type: json
        name: ver
        json: [".version"]
      - type: dsl
        name: tok2
        dsl: ["tok"]
    matchers:
      - type: dsl
        dsl:
          - "status_code == 200 && contains(body, 'abc123')"
          - "tok == 'abc123'"
          - "tok2 == 'abc123'"
          - "regex('^\\\\{', body)"
          - "len(body) > 10"
          - "compare_versions(ver, '>=', '1.0')"
          - "contains(to_lower(header), 'apache')"
`))
	if err != nil {
		t.Fatalf("Parse dsl template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
}

// DSL syntax errors fail at load, not silently at scan time; unknown
// functions parse but never fire (evaluation error -> no match).
func TestDSLValidationAndUnknownFunction(t *testing.T) {
	if _, err := Parse([]byte(`
id: dsl-bad
info: {name: Bad, severity: low}
requests:
  - path: /
    matchers:
      - type: dsl
        dsl: ["status_code ==="]
`)); err == nil {
		t.Fatal("syntactically broken DSL was accepted")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	tmpl, err := Parse([]byte(`
id: dsl-unknown-fn
info: {name: Unknown fn, severity: low}
requests:
  - path: /
    matchers:
      - type: dsl
        dsl: ["evil_function(body)"]
`))
	if err != nil {
		t.Fatalf("Parse unknown-fn template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 0 {
		t.Fatalf("unknown DSL function fired a finding: %+v", findings)
	}
}

// Inline payload lists expand (pitchfork lockstep) into one request per
// combination, substituted into path/body/headers at load time.
func TestParseAndRunNucleiPayloads(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/item/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: payload-test
info: {name: Payload probe, severity: low}
http:
  - method: GET
    path:
      - "{{BaseURL}}/item/{{id}}"
    attack: pitchfork
    payloads:
      id: ["1", "2"]
    matchers:
      - type: word
        part: body
        words: ["ok"]
`))
	if err != nil {
		t.Fatalf("Parse payload template: %v", err)
	}
	if len(tmpl.Requests) != 2 {
		t.Fatalf("expanded requests = %d, want 2", len(tmpl.Requests))
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
}

// Extractor-only blocks (no matchers, common in the corpus) fire exactly
// when an extractor captured a value; a miss produces no finding. Raw
// requests carrying @-directives parse, and part: response is accepted.
func TestExtractorOnlyRawDirectiveAndResponsePart(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hit", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "version=1.2.3")
	})
	mux.HandleFunc("/miss", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "nothing here")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	extractorOnly := `
id: extractor-only-test
info: {name: Extractor only, severity: info}
http:
  - raw:
      - |
        @timeout 20s
        GET /hit HTTP/1.1
        Host: {{Hostname}}

    extractors:
      - type: regex
        name: ver
        regex: ["version=([0-9.]+)"]
`
	tmpl, err := Parse([]byte(extractorOnly))
	if err != nil {
		t.Fatalf("Parse extractor-only template: %v", err)
	}
	if len(tmpl.Requests) != 1 || tmpl.Requests[0].Method != "GET" || tmpl.Requests[0].Path != "/hit" {
		t.Fatalf("raw directive parse = %+v, want GET /hit", tmpl.Requests)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("extractor-only findings = %d, want 1 (captured): %+v", len(findings), findings)
	}

	extractorMiss := strings.ReplaceAll(extractorOnly, "/hit", "/miss")
	extractorMiss = strings.ReplaceAll(extractorMiss, "extractor-only-test", "extractor-miss-test")
	tmplMiss, err := Parse([]byte(extractorMiss))
	if err != nil {
		t.Fatalf("Parse miss template: %v", err)
	}
	findings, errs = Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmplMiss})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 0 {
		t.Fatalf("extractor miss produced a finding: %+v", findings)
	}

	responsePart, err := Parse([]byte(`
id: response-part-test
info: {name: Response part, severity: low}
requests:
  - path: /hit
    matchers:
      - type: word
        part: response
        words: ["version=1.2.3"]
`))
	if err != nil {
		t.Fatalf("Parse part:response template: %v", err)
	}
	findings, errs = Run(context.Background(), srv.URL, testGuard(t, false), []Template{responsePart})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("part:response findings = %d, want 1", len(findings))
	}
}

// kval extractors pull a named key out of header/body key-value lines,
// case-insensitively, feeding later requests as variables.
func TestRunTemplatesKVal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		// kval is line-oriented: plain key=value body lines, not JSON.
		fmt.Fprint(w, "token=abc")
	}))
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: kval-test
info: {name: KVal probe, severity: low}
requests:
  - path: /
    extractors:
      - type: kval
        name: ctype
        kval: ["content_type"]
      - type: kval
        name: tok
        kval: ["token"]
    matchers:
      - type: dsl
        dsl: ["contains(ctype, 'application/json') && tok == 'abc'"]
`))
	if err != nil {
		t.Fatalf("Parse kval template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("kval findings = %d, want 1 (both keys captured): %+v", len(findings), findings)
	}
}

// Nuclei named parts resolve to a response header by name (underscores for
// dashes, optional _N response index) or to an earlier extractor variable;
// requests with no matchers/extractors are legal setup steps that never
// produce a finding.
func TestNamedPartsAndSetupRequest(t *testing.T) {
	var hits int
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "plain")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: named-parts-test
info: {name: Named parts, severity: low}
http:
  - method: GET
    path:
      - "{{BaseURL}}/redirect"

  - method: GET
    path:
      - "{{BaseURL}}/next"
    matchers-condition: and
    matchers:
      - type: word
        part: content_type_2
        words: ["text/plain"]
      - type: word
        part: content_type_1
        words: ["application/json"]
    extractors:
      - type: regex
        name: loc
        part: location_1
        regex: ["/next"]
`))
	if err != nil {
		t.Fatalf("Parse named-part template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if hits != 2 {
		t.Fatalf("server hits = %d, want 2 (setup request must still run)", hits)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
}

// xpath extractors evaluate over the response parsed as HTML, including
// attribute selections, and feed later matchers as variables.
func TestRunTemplatesXPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><title>Meduza Stealer</title></head><body><input name="authenticity_token" value="tok-123"></body></html>`)
	}))
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: xpath-test
info: {name: XPath extraction, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    extractors:
      - type: xpath
        name: title
        xpath: ["/html/head/title"]
      - type: xpath
        name: token
        xpath: ['//input[@name="authenticity_token"]/@value']
    matchers:
      - type: dsl
        dsl: ["title == 'Meduza Stealer' && token == 'tok-123'"]
`))
	if err != nil {
		t.Fatalf("Parse xpath template: %v", err)
	}
	const page = `<html><head><title>Meduza Stealer</title></head><body><input name="authenticity_token" value="tok-123"></body></html>`
	if v, ok := extractXPath(page, []string{"/html/head/title"}); !ok || v != "Meduza Stealer" {
		t.Fatalf("extractXPath(title) = %q,%v", v, ok)
	}
	if v, ok := extractXPath(page, []string{`//input[@name="authenticity_token"]/@value`}); !ok || v != "tok-123" {
		t.Fatalf("extractXPath(attr) = %q,%v", v, ok)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("xpath findings = %d, want 1", len(findings))
	}

	if _, err := Parse([]byte(`
id: xpath-bad
info: {name: Bad xpath, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    extractors:
      - type: xpath
        name: broken
        xpath: ["//*[unclosed"]
`)); err == nil {
		t.Fatal("invalid xpath expression accepted at load")
	}
}

// Local OAST: the target fetches the {{interactsh-url}} callback during
// request handling; the interactsh_protocol matcher fires on the
// captured HTTP interaction. Skips on hosts whose resolver does not map
// *.localhost to loopback (the mechanism the local listener relies on).
func TestRunTemplatesOASTLocalCallback(t *testing.T) {
	if _, err := net.LookupHost("sift-oast-probe.localhost"); err != nil {
		t.Skipf("*.localhost does not resolve here: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/trigger", func(w http.ResponseWriter, r *http.Request) {
		cb := r.URL.Query().Get("cb")
		if cb != "" {
			client := &http.Client{Timeout: 2 * time.Second}
			if resp, err := client.Get("http://" + cb + "/callback"); err == nil {
				resp.Body.Close()
			}
		}
		fmt.Fprint(w, "triggered")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: oast-test
info: {name: OAST probe, severity: high}
requests:
  - path: "/trigger?cb={{interactsh-url}}"
    matchers:
      - type: word
        part: interactsh_protocol
        words: ["http"]
`))
	if err != nil {
		t.Fatalf("Parse oast template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (local OAST callback): %+v", len(findings), findings)
	}
}

// Multi-response parts: a matcher on the second request can scope to the
// first response's body via part: body_1 (Nuclei multi-request shape).
func TestRunTemplatesIndexedPart(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/first", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "token=xyz")
	})
	mux.HandleFunc("/second", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "unrelated")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmpl, err := Parse([]byte(`
id: indexed-part-test
info: {name: Indexed part, severity: low}
requests:
  - path: /first
    matchers:
      - type: word
        words: ["token=xyz"]
  - path: /second
    matchers:
      - type: word
        part: body_1
        words: ["token=xyz"]
      - type: dsl
        dsl: ["contains(body_1, 'xyz')"]
`))
	if err != nil {
		t.Fatalf("Parse indexed-part template: %v", err)
	}
	findings, errs := Run(context.Background(), srv.URL, testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2 (both requests): %+v", len(findings), findings)
	}
	if !strings.HasSuffix(findings[1].URL, "/second") {
		t.Fatalf("second finding URL = %q, want /second (body_1 matcher fired on wrong request)", findings[1].URL)
	}
}

// TestPayloadCombosBatteringram pins the fourth Nuclei attack mode: every
// position receives the same payload value at once.
func TestPayloadCombosBatteringram(t *testing.T) {
	got, err := payloadCombos(map[string][]string{
		"user": {"admin", "root", "guest"},
		"pass": {"a", "b", "c"},
	}, "batteringram")
	if err != nil {
		t.Fatalf("payloadCombos: %v", err)
	}
	want := []map[string]string{
		{"pass": "a", "user": "admin"},
		{"pass": "b", "user": "root"},
		{"pass": "c", "user": "guest"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d combos, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i]["user"] != want[i]["user"] || got[i]["pass"] != want[i]["pass"] {
			t.Errorf("combo %d = %v, want %v", i, got[i], want[i])
		}
	}

	// A shorter list keeps its last value instead of running out.
	got, err = payloadCombos(map[string][]string{"a": {"1", "2", "3"}, "b": {"x"}}, "batteringram")
	if err != nil {
		t.Fatalf("payloadCombos: %v", err)
	}
	if len(got) != 3 || got[2]["a"] != "3" || got[2]["b"] != "x" {
		t.Fatalf("short-list combos = %v", got)
	}
}

// TestUnsupportedFamiliesFailWithAReason pins the error an operator sees when
// a Nuclei document uses a protocol the compat layer cannot lower. It used to
// be the strict decoder's "field author not found in type templates.Info",
// which points at metadata instead of the real cause.
func TestUnsupportedFamiliesFailWithAReason(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		want string
	}{
		{
			"file",
			"id: file-check\ninfo:\n  name: f\n  author: x\n  severity: low\nfile:\n  - extensions: [\"txt\"]\n    max-size: 1024\n",
			`unsupported protocol block "file"`,
		},
		{
			"headless",
			"id: headless-check\ninfo:\n  name: h\n  author: x\n  severity: low\nheadless:\n  - steps:\n      - args:\n          url: \"{{BaseURL}}\"\n        action: navigate\n",
			`unsupported protocol block "headless"`,
		},
		{
			"javascript",
			"id: js-check\ninfo:\n  name: j\n  author: x\n  severity: low\njavascript:\n  - code: \"log('x')\"\n",
			`unsupported protocol block "javascript"`,
		},
		{
			"code",
			"id: code-check\ninfo:\n  name: c\n  author: x\n  severity: low\ncode:\n  - engine: [\"python3\"]\n    source: \"print(1)\"\n",
			`unsupported protocol block "code"`,
		},
		{
			"workflows",
			"id: wf\ninfo:\n  name: w\n  author: x\n  severity: low\nworkflows:\n  - template: a.yaml\n",
			`unsupported protocol block "workflows"`,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			if err == nil {
				t.Fatalf("%s document parsed; it cannot run without extra machinery", c.name)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %q, want %q", err, c.want)
			}
		})
	}
}

// A DAST-style http block has payloads and fuzzing but no fixed request. It
// must say so instead of "at least one request is required".
func TestDASTBlockFailsWithAReason(t *testing.T) {
	_, err := Parse([]byte(`
id: dast-check
info:
  name: d
  author: x
  severity: high
http:
  - pre-condition:
      - type: dsl
        dsl:
          - 'method == "GET"'
    payloads:
      injection:
        - "'"
    fuzzing:
      - part: query
        type: replace
        fuzz:
          - "{{injection}}"
    matchers:
      - type: word
        words: ["SQL syntax"]
`))
	if err == nil {
		t.Fatal("a fuzzing-only http block parsed")
	}
	if !strings.Contains(err.Error(), "DAST/fuzzing") {
		t.Errorf("error = %q, want a DAST reason", err)
	}
}

// A malformed document with no recognizable family keeps the strict error,
// and a native typo still fails strictly.
func TestMalformedKeepsTheStrictError(t *testing.T) {
	_, err := Parse([]byte("id: [unclosed\n"))
	if err == nil || !strings.Contains(err.Error(), "templates: parse:") {
		t.Errorf("malformed YAML error = %v", err)
	}

	_, err = Parse([]byte("id: x\ninfo:\n  name: n\n  severity: low\n  nonsense_field: 1\nrequests:\n  - path: /\n"))
	if err == nil || !strings.Contains(err.Error(), "nonsense_field") {
		t.Errorf("a native typo must stay a strict error, got %v", err)
	}
}
