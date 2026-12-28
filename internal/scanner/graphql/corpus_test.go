package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// gqlCorpusCase is one endpoint personality. Empty response fields fall back
// to the hardened defaults (no introspection, collapsed aliases, depth errors).
type gqlCorpusCase struct {
	name          string
	baseline      string
	introspection string
	aliases       string
	depth         string
	want          []string
}

func gqlKinds(fs []Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range fs {
		if _, ok := seen[f.Kind]; ok {
			continue
		}
		seen[f.Kind] = struct{}{}
		out = append(out, f.Kind)
	}
	sort.Strings(out)
	return out
}

func gqlKindsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// aliasData renders {"data":{"q0":<val>,...}} for n aliases.
func aliasData(n int, val string) string {
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = fmt.Sprintf(`"q%d":%s`, i, val)
	}
	return `{"data":{` + strings.Join(parts, ",") + `}}`
}

// TestCorpusBenignAndMalicious is the GraphQL regression corpus: error-shaped
// 200s and empty schemas must not be reported, real introspection/batching/
// depth exposure must be.
func TestCorpusBenignAndMalicious(t *testing.T) {
	t.Parallel()
	const maxAliases = 5
	cases := []gqlCorpusCase{
		// --- benign ---
		{name: "hardened-defaults"},
		{name: "non-graphql", baseline: `{"errors":[{"message":"not found"}]}`},
		{name: "html-gateway", baseline: `<html><body>502 Bad Gateway</body></html>`},
		{name: "baseline-null-typename", baseline: `{"data":{"__typename":null}}`},
		{name: "introspection-empty-schema", introspection: `{"data":{"__schema":{}}}`},
		{name: "introspection-null-querytype", introspection: `{"data":{"__schema":{"queryType":null,"types":[]}}}`},
		{name: "introspection-error-200", introspection: `{"errors":[{"message":"introspection disabled"}]}`},
		{name: "aliases-partial", aliases: aliasData(3, `"Query"`)},
		{name: "aliases-collapsed", aliases: aliasData(1, `"Query"`)},
		{name: "aliases-null", aliases: aliasData(maxAliases, "null")},
		{name: "depth-rejected", depth: `{"errors":[{"message":"Query depth limit exceeded"}]}`},
		{name: "depth-null-data", depth: `{"data":null}`},

		// --- malicious ---
		{name: "introspection-querytype", introspection: `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`, want: []string{"introspection"}},
		{name: "introspection-types", introspection: `{"data":{"__schema":{"types":[{"name":"User"}]}}}`, want: []string{"introspection"}},
		{name: "sensitive-mutation", introspection: `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation","fields":[{"name":"transfer"},{"name":"verifyOtp"}]}}}}`, want: []string{"introspection", "sensitive-field"}},
		{name: "aliases-full", aliases: aliasData(maxAliases, `"Query"`), want: []string{"batch-alias"}},
		{name: "depth-accepted", depth: `{"data":{"__schema":{"types":[]}}}`, want: []string{"depth-dos"}},
		{name: "all-three", introspection: `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`, aliases: aliasData(maxAliases, `"Query"`), depth: `{"data":{"__schema":{"types":[]}}}`, want: []string{"batch-alias", "depth-dos", "introspection"}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseline := tc.baseline
			if baseline == "" {
				baseline = `{"data":{"__typename":"Query"}}`
			}
			introspection := tc.introspection
			if introspection == "" {
				introspection = `{"errors":[{"message":"introspection disabled"}]}`
			}
			aliases := tc.aliases
			if aliases == "" {
				aliases = aliasData(1, `"Query"`)
			}
			depth := tc.depth
			if depth == "" {
				depth = `{"errors":[{"message":"depth limit"}]}`
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Query string `json:"query"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				q := req.Query
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.Contains(q, "q0:__typename"):
					_, _ = w.Write([]byte(aliases))
				case strings.HasPrefix(q, "{__schema{types{fields{type{"):
					_, _ = w.Write([]byte(depth))
				case strings.Contains(q, "__schema"):
					_, _ = w.Write([]byte(introspection))
				default:
					_, _ = w.Write([]byte(baseline))
				}
			}))
			defer srv.Close()

			rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: maxAliases, MaxDepth: 4})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			got := gqlKinds(rep.Findings)
			if !gqlKindsEqual(got, tc.want) {
				t.Fatalf("findings = %v, want %v (%+v)", got, tc.want, rep.Findings)
			}
		})
	}
}

// TestCorpusUnreachableNeverReports proves that a non-GraphQL endpoint yields an
// unreachable report with notes and no findings.
func TestCorpusUnreachableNeverReports(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"welcome to the API"}`))
	}))
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Reachable || len(rep.Findings) != 0 || len(rep.Notes) == 0 {
		t.Fatalf("report = %+v", rep)
	}
}
