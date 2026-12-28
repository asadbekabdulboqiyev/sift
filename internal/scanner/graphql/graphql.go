// Package graphql probes a banking GraphQL endpoint for the three abuses that
// matter in front of a mobile-banking API: batching/alias overloading (one HTTP
// request that brute-forces 2FA/OTP), schema introspection with sensitive
// banking mutations, and unbounded query depth.
//
// # Safety
//
// Every probe is read-only and bounded. The batching probe uses __typename -
// never verifyOtp or any mutation - so it demonstrates the primitive without
// touching an account. The depth probe nests introspection fields up to a
// configured cap and reads a capped response; it never sends a mutation, and
// it never builds a query deeper than MaxDepth. A server that rejects the
// probe is reported as rejecting it, not crashed.
package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Defaults bound the probes. They are small on purpose: this is a check, not a
// load test.
const (
	DefaultMaxAliases = 20
	DefaultMaxDepth   = 6
	maxResponseBytes  = 2 << 20 // 2 MiB
)

// Config controls one GraphQL scan.
type Config struct {
	// Endpoint is the GraphQL HTTP endpoint (required).
	Endpoint string
	// Client is the HTTP client to use (nil = a client with Timeout).
	Client *http.Client
	// Timeout applies when Client is nil.
	Timeout time.Duration
	// Headers are added to every request (Authorization, cookies, ...).
	Headers map[string]string
	// MaxAliases is the number of aliases sent in the batching probe.
	MaxAliases int
	// MaxDepth is the deepest nesting the depth probe may send.
	MaxDepth int
}

// Finding is one confirmed GraphQL weakness.
type Finding struct {
	Kind        string `json:"kind"` // batch-alias, introspection, sensitive-field, depth-dos
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	CWE         string `json:"cwe,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Report is the outcome of a scan.
type Report struct {
	Endpoint  string    `json:"endpoint"`
	Reachable bool      `json:"reachable"`
	Probes    int       `json:"probes"`
	Findings  []Finding `json:"findings,omitempty"`
	Notes     []string  `json:"notes,omitempty"`
}

// Has reports whether a finding kind was confirmed.
func (r *Report) Has(kind string) bool {
	for _, f := range r.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// Scan probes cfg.Endpoint. A non-GraphQL endpoint is not an error: the report
// comes back unreachable with a note.
func Scan(ctx context.Context, cfg Config) (*Report, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("graphql: endpoint is required")
	}
	client := cfg.Client
	if client == nil {
		to := cfg.Timeout
		if to <= 0 {
			to = 10 * time.Second
		}
		client = &http.Client{Timeout: to}
	}
	maxAliases := cfg.MaxAliases
	if maxAliases <= 0 {
		maxAliases = DefaultMaxAliases
	}
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	s := &scanner{endpoint: endpoint, client: client, headers: cfg.Headers}
	rep := &Report{Endpoint: endpoint}

	// 1. Baseline: is this GraphQL at all?
	baseline, err := s.query(ctx, `{__typename}`)
	if err != nil {
		return nil, err
	}
	rep.Probes++
	data, _ := baseline.data()
	if tn, ok := data["__typename"]; !ok || tn == nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the endpoint did not answer a GraphQL query with __typename (HTTP %d)", baseline.status))
		return rep, nil
	}
	rep.Reachable = true

	// 2. Introspection and sensitive banking fields.
	schema, err := s.query(ctx, `{__schema{queryType{name fields{name}} mutationType{name fields{name}} types{name kind fields{name}}}}`)
	if err != nil {
		return nil, err
	}
	rep.Probes++
	if sch, ok := schema.schema(); ok && introspectionExposed(sch) {
		rep.Findings = append(rep.Findings, Finding{
			Kind:        "introspection",
			Severity:    "medium",
			Title:       "GraphQL introspection is enabled",
			Evidence:    "the endpoint answered __schema with query/mutation type details; an attacker can enumerate every field and argument",
			CWE:         "CWE-200",
			Remediation: "disable introspection in production (persisted queries or a deny-list on __schema/__type) and keep it on only for authenticated schema review",
		})
		if mut, ok := sch["mutationType"].(map[string]any); ok {
			if fields, ok := mut["fields"].([]any); ok {
				var sensitive []string
				for _, f := range fields {
					fm, ok := f.(map[string]any)
					if !ok {
						continue
					}
					name, _ := fm["name"].(string)
					if sensitiveBankingField(name) {
						sensitive = append(sensitive, name)
					}
				}
				if len(sensitive) > 0 {
					if len(sensitive) > 20 {
						sensitive = sensitive[:20]
					}
					rep.Findings = append(rep.Findings, Finding{
						Kind:        "sensitive-field",
						Severity:    "high",
						Title:       "Sensitive banking mutations are exposed through introspection",
						Evidence:    "introspection named mutations: " + strings.Join(sensitive, ", "),
						CWE:         "CWE-200",
						Remediation: "remove privileged mutations from the public schema, require field-level authorization, and disable introspection for unauthenticated callers",
					})
				}
			}
		}
	}

	// 3. Batching / alias overloading. Twenty aliases of a harmless field: if
	// every alias executes in one HTTP request, the same request shape can
	// carry twenty verifyOtp attempts past an HTTP-level rate limit.
	var aliases strings.Builder
	aliases.WriteString("{")
	for i := 0; i < maxAliases; i++ {
		fmt.Fprintf(&aliases, "q%d:__typename ", i)
	}
	aliases.WriteString("}")
	batch, err := s.query(ctx, aliases.String())
	if err != nil {
		return nil, err
	}
	rep.Probes++
	if bd, ok := batch.data(); ok {
		resolved := aliasResultsResolved(bd, maxAliases)
		if resolved == maxAliases {
			rep.Findings = append(rep.Findings, Finding{
				Kind:        "batch-alias",
				Severity:    "medium",
				Title:       "Alias overloading: many operations execute in one HTTP request",
				Evidence:    fmt.Sprintf("%d/%d aliased fields resolved from a single request - an OTP/2FA mutation can be brute-forced in one round trip unless the resolver counts attempts", resolved, maxAliases),
				CWE:         "CWE-307",
				Remediation: "limit the number of root fields/aliases per request, rate-limit per resolver operation (not per HTTP request), and add attempt counters with lockout on OTP verification",
			})
		} else if resolved > 1 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d/%d aliases resolved: partial batching", resolved, maxAliases))
		}
	}

	// 4. Bounded depth probe. Introspection nesting is used because it never
	// touches business data. Opening braces per query: 1 root + __schema + types
	// + 2 per fields/type pair, so pairs = (maxDepth-2)/2 keeps the query at
	// maxDepth+1 opening braces - never deeper than the cap.
	pairs := (maxDepth - 2) / 2
	if pairs < 0 {
		pairs = 0
	}
	deep := "__schema{types{" + strings.Repeat("fields{type{", pairs) + "name" + strings.Repeat("}}", pairs) + "}}"
	depthResp, err := s.query(ctx, "{"+deep+"}")
	if err != nil {
		return nil, err
	}
	rep.Probes++
	if dd, ok := depthResp.data(); ok && len(dd) > 0 && len(depthResp.errors()) == 0 {
		rep.Findings = append(rep.Findings, Finding{
			Kind:        "depth-dos",
			Severity:    "low",
			Title:       "No query-depth limit rejected a bounded nested query",
			Evidence:    fmt.Sprintf("a query nested %d levels was accepted; deep circular queries can exhaust resolver work", maxDepth),
			CWE:         "CWE-400",
			Remediation: "enforce a maximum query depth and complexity budget (e.g. depth 10, cost 1000) before execution",
		})
	} else if len(depthResp.errors()) > 0 {
		rep.Notes = append(rep.Notes, "the depth probe was rejected by the endpoint (a depth limit or validation rule is active)")
	}
	return rep, nil
}

// sensitiveBankingField matches field names that move money or read secrets.
func sensitiveBankingField(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, s := range []string{"transfer", "withdraw", "cardpin", "card_pin", "pin", "balance", "otp", "verifyotp", "password", "token", "secret", "apikey", "api_key", "payment", "payout", "refund"} {
		if n == s || strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// introspectionExposed reports whether a __schema response carries real schema
// metadata: a named queryType or a non-empty types list. An HTTP 200 whose body
// is a generic error JSON (or an empty __schema object) is not introspection.
func introspectionExposed(sch map[string]any) bool {
	if qt, ok := sch["queryType"].(map[string]any); ok {
		if name, _ := qt["name"].(string); strings.TrimSpace(name) != "" {
			return true
		}
	}
	if types, ok := sch["types"].([]any); ok && len(types) > 0 {
		return true
	}
	return false
}

// aliasResultsResolved counts how many of q0..qN-1 came back as separate,
// non-nil entries. GraphQL merges fields by response key, so N distinct keys
// proves N independent executions (their scalar values may legitimately be
// equal, e.g. __typename). A server that collapses the aliases into one entry
// scores 1 and is not reported as batchable.
func aliasResultsResolved(data map[string]any, n int) int {
	resolved := 0
	for i := 0; i < n; i++ {
		if v, ok := data[fmt.Sprintf("q%d", i)]; ok && v != nil {
			resolved++
		}
	}
	return resolved
}

type scanner struct {
	endpoint string
	client   *http.Client
	headers  map[string]string
}

type queryResponse struct {
	status int
	raw    map[string]any
}

// data returns the GraphQL data object.
func (q queryResponse) data() (map[string]any, bool) {
	d, ok := q.raw["data"].(map[string]any)
	return d, ok
}

// errors returns the GraphQL errors array (nil when the response was clean).
func (q queryResponse) errors() []any {
	e, _ := q.raw["errors"].([]any)
	return e
}

func (q queryResponse) schema() (map[string]any, bool) {
	d, ok := q.data()
	if !ok {
		return nil, false
	}
	sch, ok := d["__schema"].(map[string]any)
	return sch, ok
}

// query posts one GraphQL operation and reads a bounded response.
func (s *scanner) query(ctx context.Context, q string) (queryResponse, error) {
	payload, err := json.Marshal(map[string]string{"query": q})
	if err != nil {
		return queryResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return queryResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/graphql-response+json, application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return queryResponse{}, fmt.Errorf("graphql: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return queryResponse{}, fmt.Errorf("graphql: read response: %w", err)
	}
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)
	return queryResponse{status: resp.StatusCode, raw: raw}, nil
}
