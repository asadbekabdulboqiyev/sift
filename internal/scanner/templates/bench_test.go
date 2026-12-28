package templates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

// The benchmarks below isolate the CPU-bound paths of a template run (matcher
// evaluation, DSL evaluation, JSON extraction, parsing) from loopback I/O, so
// optimizations are measured against a stable signal.

func benchHaystack(n int) (header, body string) {
	var b strings.Builder
	for b.Len() < n {
		b.WriteString("Content-Type: application/json\nServer: nginx/1.25.3\nX-Trace: abcdef0123456789\n")
	}
	header = b.String()
	b.Reset()
	for b.Len() < n {
		b.WriteString(`{"status":"ok","items":[{"id":1,"name":"alpha"},{"id":2,"name":"beta"}],"errors":[]}`)
	}
	return header, b.String()
}

func benchEnv(header, body string) dslEnv {
	return dslEnv{
		StatusCode: 200,
		Body:       body,
		Header:     header,
		Host:       "example.com",
		Port:       "443",
		Bodies:     []string{body},
		Headers:    []string{header},
		Vars:       map[string]string{"version": "1.2.3"},
		All:        header + "\n" + body,
		Lower:      &lowerCache{},
	}
}

func BenchmarkEvalMatcherWord(b *testing.B) {
	header, body := benchHaystack(64 << 10)
	env := benchEnv(header, body)
	m := Matcher{Type: "word", Part: "all", Words: []string{"alpha", "missing", "beta"}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if ok, _ := evalMatcher(m, 200, header, body, env); !ok {
			b.Fatal("expected a match")
		}
	}
}

// Three case-insensitive matchers over the same 64 KiB body: one lowercased
// view per response (cached) instead of one per matcher.
func BenchmarkEvalMatcherWordCaseInsensitive(b *testing.B) {
	header, body := benchHaystack(64 << 10)
	matchers := []Matcher{
		{Type: "word", Part: "body", CaseInsensitive: true, Words: []string{"ALPHA"}},
		{Type: "word", Part: "body", CaseInsensitive: true, Words: []string{"MISSING"}},
		{Type: "word", Part: "body", CaseInsensitive: true, Words: []string{"BETA"}},
	}
	b.Run("uncached", func(b *testing.B) {
		env := benchEnv(header, body)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			env.Lower = nil
			for _, m := range matchers {
				_, _ = evalMatcher(m, 200, header, body, env)
			}
		}
	})
	b.Run("cached", func(b *testing.B) {
		env := benchEnv(header, body)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			env.Lower = &lowerCache{}
			for _, m := range matchers {
				_, _ = evalMatcher(m, 200, header, body, env)
			}
		}
	})
}

func BenchmarkEvalMatcherRegex(b *testing.B) {
	header, body := benchHaystack(64 << 10)
	env := benchEnv(header, body)
	tmpl, err := Parse([]byte(`
id: bench-regex
info: {name: Bench regex, severity: info}
requests:
  - path: /
    matchers:
      - type: regex
        part: body
        regex: ['"name":"(alpha|beta)"']
`))
	if err != nil {
		b.Fatal(err)
	}
	m := tmpl.Requests[0].Matchers[0]
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if ok, _ := evalMatcher(m, 200, header, body, env); !ok {
			b.Fatal("expected a match")
		}
	}
}

func BenchmarkEvalMatcherDSL(b *testing.B) {
	header, body := benchHaystack(16 << 10)
	env := benchEnv(header, body)
	tmpl, err := Parse([]byte(`
id: bench-dsl
info: {name: Bench dsl, severity: info}
requests:
  - path: /
    matchers:
      - type: dsl
        dsl: ["status_code == 200 && contains(body, 'alpha') && len(body) > 100 && to_lower(header) != ''"]
`))
	if err != nil {
		b.Fatal(err)
	}
	m := tmpl.Requests[0].Matchers[0]
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if ok, _ := evalMatcher(m, 200, header, body, env); !ok {
			b.Fatal("expected a match")
		}
	}
}

func BenchmarkExtractJSONPath(b *testing.B) {
	items := strings.Repeat(`{"id":1,"name":"alpha"},`, 200)
	body := `{"status":"ok","items":[` + strings.TrimSuffix(items, ",") + `]}`
	paths := []string{".items[0].name", ".status"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := extractJSONPath(body, paths); !ok {
			b.Fatal("expected a match")
		}
	}
}

func BenchmarkSubstituteVars(b *testing.B) {
	vars := map[string]string{"BaseURL": "https://example.com", "Hostname": "example.com", "Port": "443", "version": "1.2.3"}
	s := "{{BaseURL}}/api/{{version}}?h={{Hostname}}&p={{Port}}"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := substituteVars(s, vars); err != nil {
			b.Fatal(err)
		}
	}
}

// testGuardBench builds a permissive, effectively unthrottled guard.
func testGuardBench(b *testing.B) *scanner.Guard {
	b.Helper()
	g, err := scanner.NewGuard(scanner.GuardConfig{
		AllowAll: true, Intrusive: true,
		RPS: 100_000, MaxRequests: 1 << 40, Timeout: 10 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	return g
}

func BenchmarkRunDNS(b *testing.B) {
	f := &fakeDNS{txt: []string{"v=spf1 -all"}}
	old := dnsClient
	dnsClient = f
	defer func() { dnsClient = old }()
	tmpl, err := Parse([]byte(`
id: bench-dns
info: {name: Bench dns, severity: info}
dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=spf1"]
`))
	if err != nil {
		b.Fatal(err)
	}
	gate := testGuardBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, errs := Run(context.Background(), "http://example.com", gate, []Template{tmpl})
		if len(errs) != 0 || len(findings) != 1 {
			b.Fatalf("findings=%d errs=%v", len(findings), errs)
		}
	}
}

// BenchmarkRunHTTP measures a full template run against a local HTTP server:
// the I/O floor plus the engine overhead around it.
func BenchmarkRunHTTP(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Server", "bench")
		_, _ = w.Write([]byte(`{"status":"ok","version":"1.2.3"}`))
	}))
	defer srv.Close()
	tmpl, err := Parse([]byte(`
id: bench-http
info: {name: Bench http, severity: info}
requests:
  - path: /health
    condition: and
    matchers:
      - type: word
        part: body
        words: ["status"]
      - type: regex
        part: body
        regex: ['"version":"[0-9.]+"']
      - type: dsl
        dsl: ["status_code == 200 && len(body) > 10"]
`))
	if err != nil {
		b.Fatal(err)
	}
	gate := testGuardBench(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, errs := Run(context.Background(), srv.URL, gate, []Template{tmpl})
		if len(errs) != 0 || len(findings) != 1 {
			b.Fatalf("findings=%d errs=%v", len(findings), errs)
		}
	}
}
