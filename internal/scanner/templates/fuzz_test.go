package templates

// fuzz_test.go - templates are loaded from operator-supplied files, often a
// downloaded corpus, so both the YAML parser and the DSL evaluator are trust
// boundaries: hostile input must be an error, never a panic, and anything the
// parser accepts must already satisfy Validate.

import (
	"testing"
)

// FuzzParseTemplate feeds arbitrary documents to the template parser.
func FuzzParseTemplate(f *testing.F) {
	for _, seed := range []string{
		`id: seed
info:
  name: Seed
  severity: info
requests:
  - path: /
    matchers:
      - type: status
        status: [200]
`,
		`id: seed-nuclei
info:
  name: Seed nuclei
  severity: low
  tags: cve,cve2021
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words: ["ok"]
`,
		`id: BAD ID
info: {name: x}
`,
		`{`,
		"",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		tmpl, err := Parse(raw)
		if err != nil {
			return
		}
		// Parse validates what it returns; a second Validate must agree,
		// otherwise the two entry points disagree about the same document.
		if err := tmpl.Validate(); err != nil {
			t.Fatalf("Parse accepted a document Validate rejects: %v\ndocument: %q", err, raw)
		}
	})
}

// FuzzEvalDSL feeds arbitrary expressions to the DSL lexer, parser and
// evaluator against a fixed response environment.
func FuzzEvalDSL(f *testing.F) {
	for _, seed := range []string{
		`status_code == 200`,
		`contains(body, "ok")`,
		`len(body) > 10 && status_code != 500`,
		`regex("a+b", body)`,
		`body_1 + header_2`,
		`(((("`,
		`contains(`,
	} {
		f.Add(seed)
	}
	env := dslEnv{
		StatusCode: 200, Body: "hello world", Header: "Server: test",
		ContentType: "text/html", ContentLength: 11, Scheme: "http",
		Host: "example.test", Port: "80",
		Bodies: []string{"hello world"}, Headers: []string{"Server: test"},
	}

	f.Fuzz(func(t *testing.T, expr string) {
		node, err := parseDSL(expr)
		if err != nil {
			return
		}
		_, _ = evalDSL(node, env)
	})
}
