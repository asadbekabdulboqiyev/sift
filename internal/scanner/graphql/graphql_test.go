package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// graphqlServer is a minimal stateful GraphQL endpoint for the tests. It
// answers __typename, introspection, aliased __typename and nested
// introspection, and records every query it saw.
type graphqlServer struct {
	mu      sync.Mutex
	queries []string
	// rejectIntrospection, singleAlias and rejectDepth shape a hardened server.
	rejectIntrospection bool
	singleAlias         bool
	rejectDepth         bool
}

func (g *graphqlServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		g.mu.Lock()
		g.queries = append(g.queries, req.Query)
		g.mu.Unlock()
		q := req.Query
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, ":__typename"):
			n := strings.Count(q, ":__typename")
			if g.singleAlias {
				n = 1
			}
			fields := map[string]any{}
			for i := 0; i < n; i++ {
				fields[fmt.Sprintf("q%d", i)] = "Query"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": fields})
		case strings.HasPrefix(q, "{__schema{types{fields{type{"):
			if g.rejectDepth {
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"message": "Query depth limit exceeded"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__schema": map[string]any{"types": []any{}}}})
		case strings.Contains(q, "__schema"):
			if g.rejectIntrospection {
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"message": "introspection is disabled"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__schema": map[string]any{
				"queryType": map[string]any{"name": "Query"},
				"mutationType": map[string]any{"name": "Mutation", "fields": []any{
					map[string]any{"name": "transfer"},
					map[string]any{"name": "verifyOtp"},
					map[string]any{"name": "echo"},
				}},
				"types": []any{},
			}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__typename": "Query"}})
		}
	})
}

func (g *graphqlServer) seen() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.queries))
	copy(out, g.queries)
	return out
}

func TestScanFindsAllAbuses(t *testing.T) {
	g := &graphqlServer{}
	srv := httptest.NewServer(g.handler())
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 12, MaxDepth: 6})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !rep.Reachable {
		t.Fatal("endpoint was not recognized as GraphQL")
	}
	for _, kind := range []string{"introspection", "sensitive-field", "batch-alias", "depth-dos"} {
		if !rep.Has(kind) {
			t.Errorf("missing finding %q (have %+v)", kind, rep.Findings)
		}
	}
	// The batching probe must use the harmless field, never an OTP mutation.
	for _, q := range g.seen() {
		if !strings.Contains(q, ":__typename") {
			continue
		}
		low := strings.ToLower(q)
		if strings.Contains(low, "mutation") || strings.Contains(low, "verifyotp") || strings.Contains(low, "otp") {
			t.Fatalf("the batching probe sent a mutation: %q", q)
		}
	}
}

func TestScanRespectsBounds(t *testing.T) {
	g := &graphqlServer{}
	srv := httptest.NewServer(g.handler())
	defer srv.Close()
	if _, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 7, MaxDepth: 4}); err != nil {
		t.Fatal(err)
	}
	for _, q := range g.seen() {
		if strings.Contains(q, ":__typename") {
			if n := strings.Count(q, ":__typename"); n != 7 {
				t.Fatalf("alias probe sent %d aliases, want 7", n)
			}
		}
		if strings.HasPrefix(q, "{__schema{types{fields{type{") {
			if depth := strings.Count(q, "{"); depth > 1+4 {
				t.Fatalf("depth probe nested %d levels, cap was 4", depth)
			}
		}
	}
}

func TestScanHardenedServer(t *testing.T) {
	g := &graphqlServer{rejectIntrospection: true, singleAlias: true, rejectDepth: true}
	srv := httptest.NewServer(g.handler())
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable {
		t.Fatal("hardened server should still be reachable")
	}
	for _, kind := range []string{"introspection", "sensitive-field", "batch-alias", "depth-dos"} {
		if rep.Has(kind) {
			t.Errorf("hardened server reported %q: %+v", kind, rep.Findings)
		}
	}
	found := false
	for _, n := range rep.Notes {
		if strings.Contains(n, "depth") {
			found = true
		}
	}
	if !found {
		t.Errorf("no note about the rejected depth probe: %v", rep.Notes)
	}
}

func TestScanNonGraphQLEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("a non-GraphQL endpoint must not be an error: %v", err)
	}
	if rep.Reachable || len(rep.Findings) != 0 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestScanHonoursCancellation(t *testing.T) {
	// A slow endpoint: the scan context expires long before the handler
	// answers, and the handler still finishes on its own so Close() cannot
	// block the test binary.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__typename": "Query"}})
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := Scan(ctx, Config{Endpoint: srv.URL}); err == nil {
		t.Fatal("a cancelled scan returned no error")
	}
}
