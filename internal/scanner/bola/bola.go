package bola

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	defaultTimeout = 10 * time.Second
	defaultMaxBody = 1 << 20 // 1 MiB

	kindBOLA   = "bola"
	kindBFLA   = "bfla"
	kindUnauth = "unauth"

	sevHigh   = "high"
	sevMedium = "medium"
)

// Request describes a single HTTP request to probe. Path is relative to
// Config.BaseURL.
type Request struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body,omitempty"`
}

// Config controls a BOLA/BFLA differential scan.
type Config struct {
	// BaseURL is the scheme+host prefix (for example "https://api.example.com").
	BaseURL string
	// UserA is the baseline/authorized header set (e.g. Authorization).
	UserA map[string]string
	// UserB is the second principal's header set.
	UserB map[string]string
	// Client is an optional HTTP client. When nil, Run constructs one with
	// Timeout (or defaultTimeout).
	Client *http.Client
	// Timeout applies when Client is nil. Zero uses defaultTimeout.
	Timeout time.Duration
	// MaxBody bounds how much of each response body is read. Zero uses
	// defaultMaxBody (1 MiB).
	MaxBody int64
}

// Finding is a single confirmed access-control issue.
type Finding struct {
	Kind        string `json:"kind"`     // bola, bfla, unauth
	Severity    string `json:"severity"` // high, medium
	Method      string `json:"method"`
	Path        string `json:"path"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// Report summarizes a Run.
type Report struct {
	Checks   int       `json:"checks"`
	Findings []Finding `json:"findings,omitempty"`
}

type exchange struct {
	Status int
	Header http.Header
	Body   []byte
	// parsed holds the JSON-decoded body when it is valid JSON; otherwise nil.
	parsed any
	jsonOK bool
}

// Run executes the dual-session differential checks. For each request it sends
// the request as User A (baseline), as User B, and unauthenticated, then
// applies the BOLA/BFLA/unauth rules. The returned Report always has
// deterministic ordering (by path, method, kind).
func Run(ctx context.Context, cfg Config, reqs []Request) (*Report, error) {
	if ctx == nil {
		return nil, errors.New("bola: nil context")
	}
	base, err := normalizeBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	cfg.BaseURL = base
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = defaultMaxBody
	}
	client, owns, err := buildClient(cfg)
	if err != nil {
		return nil, err
	}
	if owns {
		defer closeIdle(client)
	}

	report := &Report{}
	// Work on a copy so we don't mutate caller slice ordering.
	items := append([]Request(nil), reqs...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].Path != items[j].Path {
			return items[i].Path < items[j].Path
		}
		mi := strings.ToUpper(strings.TrimSpace(items[i].Method))
		mj := strings.ToUpper(strings.TrimSpace(items[j].Method))
		return mi < mj
	})

	for _, req := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		method := strings.ToUpper(strings.TrimSpace(req.Method))
		if method == "" {
			method = http.MethodGet
		}
		if err := validateMethod(method); err != nil {
			return nil, err
		}
		path := req.Path
		if strings.TrimSpace(path) == "" {
			path = "/"
		}

		a, err := doOnce(ctx, client, cfg, method, path, req, cfg.UserA)
		if err != nil {
			return nil, fmt.Errorf("bola: user A %s %s: %w", method, path, err)
		}
		b, err := doOnce(ctx, client, cfg, method, path, req, cfg.UserB)
		if err != nil {
			return nil, fmt.Errorf("bola: user B %s %s: %w", method, path, err)
		}
		u, err := doOnce(ctx, client, cfg, method, path, req, nil)
		if err != nil {
			return nil, fmt.Errorf("bola: unauth %s %s: %w", method, path, err)
		}
		report.Checks++

		findings := evaluate(method, path, req.Body, a, b, u)
		report.Findings = append(report.Findings, findings...)
	}

	sortFindings(report.Findings)
	return report, nil
}

func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("bola: BaseURL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("bola: BaseURL must be an absolute http(s) URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return "", errors.New("bola: BaseURL must be an absolute http(s) URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func buildClient(cfg Config) (*http.Client, bool, error) {
	if cfg.Client != nil {
		return cfg.Client, false, nil
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &http.Client{Timeout: timeout}, true, nil
}

func closeIdle(c *http.Client) {
	if c == nil {
		return
	}
	type idleCloser interface{ CloseIdleConnections() }
	if t, ok := c.Transport.(idleCloser); ok {
		t.CloseIdleConnections()
	}
	// http.Client with nil Transport uses DefaultTransport; CloseIdleConnections
	// is available there too, but we don't type assert the global. The default
	// transport manages its own pool; leaving it is fine for short-lived runs.
	if c.Transport == nil {
		http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	}
}

func validateMethod(method string) error {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return nil
	default:
		return fmt.Errorf("bola: unsupported method %q", method)
	}
}

func doOnce(ctx context.Context, client *http.Client, cfg Config, method, path string, req Request, principal map[string]string) (exchange, error) {
	fullURL := cfg.BaseURL + normalizePath(path)
	var body io.Reader
	if len(req.Body) > 0 && method != http.MethodGet && method != http.MethodHead {
		body = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return exchange{}, err
	}
	// Apply request-specific headers first, then principal headers so the
	// principal identity (e.g. Authorization) cannot be overridden by the
	// request template.
	for k, v := range req.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	for k, v := range principal {
		if strings.TrimSpace(k) == "" {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	if httpReq.Header.Get("Accept") == "" {
		httpReq.Header.Set("Accept", "application/json, */*")
	}

	resp, err := client.Do(httpReq) // #nosec G704 -- URL is constructed from validated BaseURL + caller-provided test path; this is a security scanner.
	if err != nil {
		return exchange{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	limited := io.LimitReader(resp.Body, cfg.MaxBody+1)
	b, err := io.ReadAll(limited)
	if err != nil {
		return exchange{}, fmt.Errorf("read body: %w", err)
	}
	if int64(len(b)) > cfg.MaxBody {
		b = b[:cfg.MaxBody]
	}
	ex := exchange{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: b}
	ex.parsed, ex.jsonOK = parseJSON(b)
	return ex, nil
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		// Allow absolute URL in Path for convenience; extract path+query.
		if u, err := url.Parse(p); err == nil {
			p = u.RequestURI()
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func parseJSON(b []byte) (any, bool) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, false
	}
	// Only accept JSON objects/arrays as structured bodies.
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	// Reject trailing garbage.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

func is2xx(status int) bool { return status >= 200 && status <= 299 }

func evaluate(method, path string, reqBody []byte, a, b, u exchange) []Finding {
	var out []Finding
	public := isPublicPath(path)

	// Unauthenticated access: flag only when the path is not a public/static
	// endpoint, unauth is 2xx, and the response carries user-specific data that
	// is structurally equal to A's. A public /health or /rates body is not a
	// finding, and neither is a generic body without identity/PII.
	if !public && is2xx(u.Status) && is2xx(a.Status) && hasUserData(a) && structurallyEqual(a, u) {
		out = append(out, Finding{
			Kind:        kindUnauth,
			Severity:    sevHigh,
			Method:      method,
			Path:        path,
			Title:       "Endpoint accessible without authentication",
			Evidence:    fmt.Sprintf("unauthenticated request returned %d with user-specific data structurally equal to authorized baseline (%d)", u.Status, a.Status),
			Remediation: "Require authentication and return 401/403 for missing or invalid credentials.",
		})
	}

	// BFLA: B gets 2xx on a request where A is 2xx/403 and B's status is 2xx with an
	// admin-shaped path or body marker. 401/403 for B is never a finding.
	bflaFound := false
	if is2xx(b.Status) && (is2xx(a.Status) || a.Status == http.StatusForbidden) {
		if reason, ok := bflaEvidence(path, reqBody, a, b); ok {
			bflaFound = true
			out = append(out, Finding{
				Kind:        kindBFLA,
				Severity:    sevHigh,
				Method:      method,
				Path:        path,
				Title:       "Broken Function Level Authorization (BFLA)",
				Evidence:    fmt.Sprintf("user B received %d on admin-shaped endpoint (%s); baseline status=%d", b.Status, reason, a.Status),
				Remediation: "Enforce function-level authorization: restrict administrative/privileged actions to authorized roles and deny by default.",
			})
		}
	}

	// BOLA: B gets 2xx AND (B's normalized body equals A's OR shares A's sensitive
	// values with the same structural path), while the unauthenticated request
	// does NOT already see the same object. The second condition is the
	// differential: if an anonymous caller sees exactly A's data, that is an
	// authentication finding, not a broken object-level authorization one.
	// A 401/403 for B is never a finding.
	// Suppress BOLA when BFLA already explains the same admin-function exposure.
	if !public && !bflaFound && is2xx(b.Status) && is2xx(a.Status) && hasUserData(a) && protectedFromUnauth(a, u) {
		same, reason := bodiesMatchForBOLA(a, b)
		if same {
			out = append(out, Finding{
				Kind:        kindBOLA,
				Severity:    sevHigh,
				Method:      method,
				Path:        path,
				Title:       "Broken Object Level Authorization (BOLA/IDOR)",
				Evidence:    fmt.Sprintf("user B received %d and %s", b.Status, reason),
				Remediation: "Enforce object-level authorization: verify the authenticated principal owns/has access to the requested resource before returning it.",
			})
		}
	}

	return out
}

// protectedFromUnauth reports whether A's object is actually protected: the
// unauthenticated exchange either failed or returned something structurally
// different from A's response. When anonymous traffic already sees A's data,
// a B==A match is not evidence of BOLA.
func protectedFromUnauth(a, u exchange) bool {
	if !is2xx(u.Status) {
		return true
	}
	return !structurallyEqual(a, u)
}

// hasUserData reports whether an exchange carries user-specific identifiers or
// PII, the signal that makes an access-control finding meaningful. For JSON
// responses the identity/sensitive key lists decide; for other bodies a small
// set of textual markers is used.
func hasUserData(ex exchange) bool {
	if ex.jsonOK {
		return hasIdentitySignal(ex.parsed) || hasSensitiveSignal(ex.parsed)
	}
	return textHasUserData(ex.Body)
}

// textHasUserData is the non-JSON fallback: an email-like value, a run of six
// or more digits (account, card, phone), or an explicit banking word.
func textHasUserData(body []byte) bool {
	s := strings.ToLower(strings.TrimSpace(string(body)))
	if s == "" {
		return false
	}
	if strings.Contains(s, "@") && strings.Contains(s, ".") {
		return true
	}
	for _, w := range []string{"account", "balance", "customer", "iban", "passport", "pinfl", "card", "owner"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run >= 6 {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// isPublicPath reports whether path targets a public or static resource where
// identical responses for every principal are expected and never evidence of a
// BOLA/unauth flaw. Matching is on normalized path segments, so
// "/api/health?x=1" and "/public/fx/rates.json" both qualify.
func isPublicPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" {
		return false
	}
	if u, err := url.Parse(p); err == nil && u.Path != "" {
		p = u.Path
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		if _, ok := staticExtensions[p[i:]]; ok {
			return true
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if _, ok := publicSegments[seg]; ok {
			return true
		}
	}
	return false
}

// publicSegments are path segments served identically to every caller:
// liveness/status probes, market rates, public data trees and static roots.
var publicSegments = map[string]struct{}{
	"health": {}, "healthz": {}, "livez": {}, "readyz": {}, "status": {},
	"metrics": {}, "version": {}, "ping": {}, "rates": {}, "rate": {},
	"currencies": {}, "public": {}, "static": {}, "assets": {},
	"favicon.ico": {}, "robots.txt": {}, "sitemap.xml": {}, "manifest.json": {},
}

// staticExtensions are file suffixes that are always public assets.
var staticExtensions = map[string]struct{}{
	".css": {}, ".js": {}, ".mjs": {}, ".map": {}, ".png": {}, ".jpg": {},
	".jpeg": {}, ".gif": {}, ".svg": {}, ".ico": {}, ".webp": {}, ".avif": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {}, ".mp4": {},
	".webm": {}, ".mp3": {}, ".pdf": {}, ".txt": {}, ".xml": {}, ".html": {},
	".htm": {},
}

// bodiesMatchForBOLA returns true when B's response indicates access to A's
// object. We require either structural+identity equality of normalized bodies,
// or sensitive identity values from A appearing in B at the same structural path.
func bodiesMatchForBOLA(a, b exchange) (bool, string) {
	// 1) Normalized body equality (JSON-structure-aware, ignoring volatile fields).
	if structurallyEqual(a, b) && !isEmptyBody(a) {
		// Ensure there is some identity/sensitive signal or the bodies are literally equal
		// for non-empty responses; this catches "B gets A's object".
		if bytes.Equal(normalizeRawBody(a.Body), normalizeRawBody(b.Body)) {
			return true, "response body is equivalent to user A's baseline response"
		}
		if hasIdentitySignal(a.parsed) || hasSensitiveSignal(a.parsed) {
			// Structurally equal after volatile-field masking and both carry identity/sensitive fields.
			if identitySubsetEqual(a.parsed, b.parsed) {
				return true, "response is structurally equivalent to user A's response with matching identity fields"
			}
		}
		// For identical non-empty JSON structures with no identity/volatile distinction
		// but equal normalized content, treat as match.
		if a.jsonOK && b.jsonOK && identitySubsetEqual(a.parsed, b.parsed) {
			return true, "response is structurally equivalent to user A's response"
		}
	}

	// 2) Sensitive field leakage: same structural path yields same sensitive value
	// that appears in A's response.
	leaks := sensitiveLeaks(a.parsed, b.parsed)
	if len(leaks) > 0 {
		return true, "response contains user A's sensitive values at " + strings.Join(leaks, ", ")
	}

	// 3) Non-JSON: exact body equality for non-empty bodies is a strong BOLA signal.
	if !a.jsonOK && !b.jsonOK {
		ab := bytes.TrimSpace(a.Body)
		bb := bytes.TrimSpace(b.Body)
		if len(ab) > 0 && bytes.Equal(ab, bb) {
			return true, "response body matches user A's baseline byte-for-byte"
		}
	}
	return false, ""
}

func isEmptyBody(ex exchange) bool {
	return len(bytes.TrimSpace(ex.Body)) == 0
}

func normalizeRawBody(b []byte) []byte {
	// For JSON, normalize through marshal of masked structure to ignore volatile fields.
	v, ok := parseJSON(b)
	if !ok {
		return bytes.TrimSpace(b)
	}
	masked := maskVolatile(v)
	out, err := json.Marshal(masked)
	if err != nil {
		return bytes.TrimSpace(b)
	}
	return out
}

// structurallyEqual compares two exchanges. For JSON bodies we compare structure
// and identity fields while ignoring volatile fields. For non-JSON, we compare
// trimmed raw bytes.
func structurallyEqual(a, b exchange) bool {
	if a.jsonOK && b.jsonOK {
		ma := maskVolatile(a.parsed)
		mb := maskVolatile(b.parsed)
		diffs := structuralDiff(ma, mb)
		if len(diffs) != 0 {
			return false
		}
		// Also require identity fields (when present) to match.
		return identitySubsetEqual(a.parsed, b.parsed)
	}
	if !a.jsonOK && !b.jsonOK {
		ab := bytes.TrimSpace(a.Body)
		bb := bytes.TrimSpace(b.Body)
		if len(ab) == 0 && len(bb) == 0 {
			return true
		}
		return bytes.Equal(ab, bb)
	}
	// One JSON, other not: not structurally equal.
	return false
}

// identitySubsetEqual requires that any identity fields present in A exist with the
// same value in B at the same structural path. If no identity fields exist, returns true.
func identitySubsetEqual(a, b any) bool {
	fields := identityFields(a, "")
	if len(fields) == 0 {
		return true
	}
	for path, aval := range fields {
		bval, ok := valueAtPath(b, path)
		if !ok {
			return false
		}
		if !valuesEqual(aval, bval) {
			return false
		}
	}
	return true
}

func hasIdentitySignal(v any) bool {
	return len(identityFields(v, "")) > 0
}

func hasSensitiveSignal(v any) bool {
	return len(sensitiveFields(v, "")) > 0
}

// structuralDiff recursively compares keys/types of two JSON-like values.
// Values are compared only for "identity" fields (see isIdentityKey); for
// non-identity fields only the presence and type are compared. Volatile fields
// (see isVolatileKey) are ignored entirely and should be masked before calling
// structuralDiff when full-structure comparison is desired.
//
// It returns human-readable diff paths (empty when structurally equivalent).
func structuralDiff(a, b any) []string {
	var diffs []string
	structuralDiffInto(a, b, "$", &diffs)
	sort.Strings(diffs)
	return diffs
}

func structuralDiffInto(a, b any, path string, diffs *[]string) {
	// nil handling
	if a == nil || b == nil {
		if a != b {
			*diffs = append(*diffs, path+": nullity differs")
		}
		return
	}

	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			*diffs = append(*diffs, path+": type object vs "+typeName(b))
			return
		}
		// union of keys, ignoring volatile keys
		keys := map[string]struct{}{}
		for k := range av {
			if isVolatileKey(k) {
				continue
			}
			keys[k] = struct{}{}
		}
		for k := range bv {
			if isVolatileKey(k) {
				continue
			}
			keys[k] = struct{}{}
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			avv, aok := av[k]
			bvv, bok := bv[k]
			child := path + "." + k
			if !aok || !bok {
				*diffs = append(*diffs, child+": missing on one side")
				continue
			}
			// identity fields: compare values too
			if isIdentityKey(k) || isSensitiveKey(k) {
				if !valuesEqual(avv, bvv) {
					// value mismatch is a diff (caller may interpret separately)
					*diffs = append(*diffs, child+": identity value differs")
					continue
				}
			}
			// otherwise compare structure/types recursively
			structuralDiffInto(avv, bvv, child, diffs)
		}
	case []any:
		bv, ok := b.([]any)
		if !ok {
			*diffs = append(*diffs, path+": type array vs "+typeName(b))
			return
		}
		// Compare by index up to min length; length difference is a structural diff.
		if len(av) != len(bv) {
			*diffs = append(*diffs, fmt.Sprintf("%s: array length %d vs %d", path, len(av), len(bv)))
		}
		n := len(av)
		if len(bv) < n {
			n = len(bv)
		}
		for i := 0; i < n; i++ {
			structuralDiffInto(av[i], bv[i], fmt.Sprintf("%s[%d]", path, i), diffs)
		}
	case string:
		if _, ok := b.(string); !ok {
			*diffs = append(*diffs, path+": type string vs "+typeName(b))
		}
	case json.Number:
		if _, ok := b.(json.Number); !ok {
			// also accept float64 from non-UseNumber decode just in case
			if _, ok2 := b.(float64); !ok2 {
				*diffs = append(*diffs, path+": type number vs "+typeName(b))
			}
		}
	case float64:
		if _, ok := b.(float64); !ok {
			if _, ok2 := b.(json.Number); !ok2 {
				*diffs = append(*diffs, path+": type number vs "+typeName(b))
			}
		}
	case bool:
		if _, ok := b.(bool); !ok {
			*diffs = append(*diffs, path+": type bool vs "+typeName(b))
		}
	default:
		// Fallback: compare type names.
		if typeName(a) != typeName(b) {
			*diffs = append(*diffs, path+": type "+typeName(a)+" vs "+typeName(b))
		}
	}
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case json.Number, float64, float32, int, int64, int32:
		return "number"
	case bool:
		return "bool"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func valuesEqual(a, b any) bool {
	switch av := a.(type) {
	case json.Number:
		bn, ok := b.(json.Number)
		if ok {
			return av.String() == bn.String()
		}
		if bf, ok := b.(float64); ok {
			af, err := av.Float64()
			if err != nil {
				return false
			}
			return af == bf
		}
		return false
	case float64:
		switch bv := b.(type) {
		case float64:
			return av == bv
		case json.Number:
			bf, err := bv.Float64()
			if err != nil {
				return false
			}
			return av == bf
		}
		return false
	case string:
		bs, ok := b.(string)
		return ok && av == bs
	case bool:
		bb, ok := b.(bool)
		return ok && av == bb
	case nil:
		return b == nil
	case map[string]any:
		bm, ok := b.(map[string]any)
		if !ok || len(av) != len(bm) {
			return false
		}
		for k, v := range av {
			bv, ok := bm[k]
			if !ok || !valuesEqual(v, bv) {
				return false
			}
		}
		return true
	case []any:
		bs, ok := b.([]any)
		if !ok || len(av) != len(bs) {
			return false
		}
		for i := range av {
			if !valuesEqual(av[i], bs[i]) {
				return false
			}
		}
		return true
	default:
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
}

// maskVolatile returns a deep copy of v with volatile fields removed so
// structural comparisons don't trip on timestamps/request IDs.
func maskVolatile(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isVolatileKey(k) {
				continue
			}
			out[k] = maskVolatile(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = maskVolatile(val)
		}
		return out
	default:
		return v
	}
}

// isVolatileKey reports whether a JSON key name is a volatile/non-deterministic
// field that should be ignored during structural comparison. The list is
// intentionally conservative (names only, case-insensitive) to avoid masking
// identity-bearing fields.
//
// Documented volatile field names: timestamp, created_at, updated_at, deleted_at,
// modified_at, last_seen, last_login, request_id, requestid, correlation_id,
// trace_id, traceid, span_id, spanid, nonce, etag, version, revision, rv, seq,
// sequence, expires_at, exp, iat, nbf, duration, latency, elapsed, took, ts,
// time, date, now, server_time, processed_at, refreshed_at.
func isVolatileKey(key string) bool {
	k := normalizeKey(key)
	_, ok := volatileKeys[k]
	return ok
}

var volatileKeys = map[string]struct{}{
	"timestamp":      {},
	"created_at":     {},
	"createdat":      {},
	"updated_at":     {},
	"updatedat":      {},
	"deleted_at":     {},
	"deletedat":      {},
	"modified_at":    {},
	"modifiedat":     {},
	"last_seen":      {},
	"lastseen":       {},
	"last_login":     {},
	"lastlogin":      {},
	"request_id":     {},
	"requestid":      {},
	"correlation_id": {},
	"correlationid":  {},
	"trace_id":       {},
	"traceid":        {},
	"span_id":        {},
	"spanid":         {},
	"nonce":          {},
	"etag":           {},
	"version":        {},
	"revision":       {},
	"rv":             {},
	"seq":            {},
	"sequence":       {},
	"expires_at":     {},
	"expiresat":      {},
	"exp":            {},
	"iat":            {},
	"nbf":            {},
	"duration":       {},
	"latency":        {},
	"elapsed":        {},
	"took":           {},
	"ts":             {},
	"time":           {},
	"date":           {},
	"now":            {},
	"server_time":    {},
	"servertime":     {},
	"processed_at":   {},
	"processedat":    {},
	"refreshed_at":   {},
	"refreshedat":    {},
}

// isIdentityKey reports whether a field is an identity-bearing field whose value
// must match for two responses to be considered the "same object" (BOLA signal).
// These are compared by value, not just type.
func isIdentityKey(key string) bool {
	k := normalizeKey(key)
	_, ok := identityKeys[k]
	return ok
}

var identityKeys = map[string]struct{}{
	"id":              {},
	"uuid":            {},
	"guid":            {},
	"user_id":         {},
	"userid":          {},
	"account_id":      {},
	"accountid":       {},
	"account":         {},
	"owner_id":        {},
	"ownerid":         {},
	"owner":           {},
	"customer_id":     {},
	"customerid":      {},
	"tenant_id":       {},
	"tenantid":        {},
	"org_id":          {},
	"orgid":           {},
	"organization_id": {},
	"organizationid":  {},
	"iban":            {},
	"email":           {},
	"username":        {},
	"ssn":             {},
	"passport":        {},
	"document":        {},
	"document_id":     {},
	"documentid":      {},
	"card_number":     {},
	"cardnumber":      {},
	"pan":             {},
}

// isSensitiveKey reports whether a key name is considered sensitive for leakage
// comparison. Sensitive values appearing in B's response at the same path as A's
// are a BOLA signal.
func isSensitiveKey(key string) bool {
	k := normalizeKey(key)
	_, ok := sensitiveKeys[k]
	return ok
}

// sensitiveKeys is a documented list of key names treated as sensitive when
// comparing responses. Values at matching structural paths are compared across
// principals. The list is intentionally name-based and conservative to avoid
// false positives on generic fields.
var sensitiveKeys = map[string]struct{}{
	"account":                {},
	"account_id":             {},
	"accountid":              {},
	"iban":                   {},
	"balance":                {},
	"pan":                    {},
	"card":                   {},
	"card_number":            {},
	"cardnumber":             {},
	"ssn":                    {},
	"social_security_number": {},
	"socialsecuritynumber":   {},
	"passport":               {},
	"email":                  {},
	"phone":                  {},
	"phone_number":           {},
	"phonenumber":            {},
	"mobile":                 {},
	"address":                {},
	"street":                 {},
	"dob":                    {},
	"date_of_birth":          {},
	"dateofbirth":            {},
	"token":                  {},
	"secret":                 {},
	"api_key":                {},
	"apikey":                 {},
	"password":               {},
	"owner":                  {},
	"owner_id":               {},
	"ownerid":                {},
	"national_id":            {},
	"nationalid":             {},
	"tax_id":                 {},
	"taxid":                  {},
}

func normalizeKey(k string) string {
	k = strings.TrimSpace(strings.ToLower(k))
	k = strings.ReplaceAll(k, "-", "_")
	k = strings.ReplaceAll(k, " ", "_")
	return k
}

// identityFields collects identity field values by structural path.
func identityFields(v any, path string) map[string]any {
	out := map[string]any{}
	collectFields(v, path, isIdentityKey, out)
	return out
}

// sensitiveFields collects sensitive field values by structural path.
func sensitiveFields(v any, path string) map[string]any {
	out := map[string]any{}
	collectFields(v, path, isSensitiveKey, out)
	return out
}

func collectFields(v any, path string, match func(string) bool, out map[string]any) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "." + k
			if path == "" {
				child = "$." + k
			}
			val := t[k]
			if match(k) {
				// Only record scalar-ish identity/sensitive values.
				if isScalar(val) {
					out[child] = val
				}
			}
			collectFields(val, child, match, out)
		}
	case []any:
		for i, item := range t {
			child := fmt.Sprintf("%s[%d]", path, i)
			if path == "" {
				child = fmt.Sprintf("$[%d]", i)
			}
			collectFields(item, child, match, out)
		}
	}
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, json.Number, float64, bool:
		return true
	default:
		return false
	}
}

func valueAtPath(v any, path string) (any, bool) {
	// path format: $.a.b[0].c
	if path == "" || path == "$" {
		return v, true
	}
	p := strings.TrimPrefix(path, "$.")
	p = strings.TrimPrefix(p, "$")
	if p == "" {
		return v, true
	}
	cur := v
	for len(p) > 0 {
		// handle [index]
		if strings.HasPrefix(p, "[") {
			end := strings.IndexByte(p, ']')
			if end < 0 {
				return nil, false
			}
			idxStr := p[1:end]
			var idx int
			if _, err := fmt.Sscanf(idxStr, "%d", &idx); err != nil {
				return nil, false
			}
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
			p = p[end+1:]
			p = strings.TrimPrefix(p, ".")
			continue
		}
		// read key until '.' or '['
		nextDot := strings.IndexByte(p, '.')
		nextBr := strings.IndexByte(p, '[')
		cut := len(p)
		if nextDot >= 0 && nextDot < cut {
			cut = nextDot
		}
		if nextBr >= 0 && nextBr < cut {
			cut = nextBr
		}
		key := p[:cut]
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := m[key]
		if !ok {
			return nil, false
		}
		cur = next
		p = p[cut:]
		p = strings.TrimPrefix(p, ".")
	}
	return cur, true
}

// sensitiveLeaks returns structural paths where B exposes the same sensitive
// scalar value as A. Only values present in A are considered (prevents flagging
// generic/public values not tied to A).
func sensitiveLeaks(a, b any) []string {
	aFields := sensitiveFields(a, "")
	if len(aFields) == 0 {
		return nil
	}
	var leaks []string
	for path, aval := range aFields {
		bval, ok := valueAtPath(b, path)
		if !ok {
			continue
		}
		if !isScalar(bval) {
			continue
		}
		// Avoid flagging empty/placeholder values.
		if isEmptyValue(aval) || isEmptyValue(bval) {
			continue
		}
		if valuesEqual(aval, bval) {
			leaks = append(leaks, path)
		}
	}
	sort.Strings(leaks)
	// cap evidence to keep it readable
	if len(leaks) > 5 {
		leaks = append(leaks[:5], fmt.Sprintf("...(+%d more)", len(leaks)-5))
	}
	return leaks
}

func isEmptyValue(v any) bool {
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		return s == "" || s == "null" || s == "undefined"
	case json.Number:
		return t.String() == "0"
	case float64:
		return t == 0
	default:
		return false
	}
}

func bflaEvidence(path string, reqBody []byte, a, b exchange) (string, bool) {
	adminPath := isAdminShapedPath(path)
	adminBody := hasAdminBodyMarker(reqBody) || hasAdminBodyMarker(a.Body) || hasAdminBodyMarker(b.Body)
	if !adminPath && !adminBody {
		return "", false
	}
	// The spec: flag only when B gets 2xx on a request where A is 2xx/403 and B's
	// status is 2xx with an admin-shaped path or body marker. We also require
	// that the response actually looks successful (not an auth error disguised as 200).
	if looksLikeAuthFailure(b) {
		return "", false
	}
	// If both A and B got 2xx with identical content on an admin path, that's a strong
	// BFLA signal (normal user can perform admin function). If A got 403 and B got 2xx,
	// also BFLA (privilege inconsistency / mis-scoped).
	// Avoid flagging when this is a generic public endpoint: require admin shape.
	var reasons []string
	if adminPath {
		reasons = append(reasons, "admin-shaped path")
	}
	if adminBody {
		reasons = append(reasons, "admin/role marker in body")
	}
	// Extra confidence: A forbidden but B allowed is suspicious; or same admin action succeeded for B.
	if a.Status == http.StatusForbidden && is2xx(b.Status) {
		reasons = append(reasons, "baseline was 403 but user B was 200")
	}
	// For the A==2xx case, only flag when path/body is clearly admin-shaped (we already have that).
	// This targets "admin function callable by a normal user".
	return strings.Join(reasons, "; "), true
}

// isAdminShapedPath reports whether the path targets an admin/privileged function.
// Documented markers (case-insensitive path segments/tokens): admin, manage,
// management, internal, staff, root, sudo, impersonate, promote, demote, role,
// roles, permission, permissions, acl, audit, export, billing-admin, backoffice,
// sudo, superuser, operator. We match on path segments to reduce false positives
// (e.g. "administrator" contains "admin" but is also admin-shaped; "administration" ok).
func isAdminShapedPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" {
		return false
	}
	// normalize separators
	p = strings.ReplaceAll(p, "\\", "/")
	segments := strings.Split(p, "/")
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		// strip query/fragment remnants if any slipped in
		if i := strings.IndexAny(seg, "?#"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if _, ok := adminPathTokens[seg]; ok {
			return true
		}
		// also check common compound forms
		for token := range adminPathTokenContains {
			if strings.Contains(seg, token) {
				return true
			}
		}
	}
	// also check full-path patterns
	for _, sub := range adminPathSubstrings {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

var adminPathTokens = map[string]struct{}{
	"admin":          {},
	"admins":         {},
	"administrator":  {},
	"administrators": {},
	"management":     {},
	"manage":         {},
	"internal":       {},
	"staff":          {},
	"root":           {},
	"sudo":           {},
	"superuser":      {},
	"superusers":     {},
	"operator":       {},
	"operators":      {},
	"backoffice":     {},
	"impersonate":    {},
	"promote":        {},
	"demote":         {},
	"roles":          {},
	"role":           {},
	"permissions":    {},
	"permission":     {},
	"acl":            {},
	"audit":          {},
}

// tokens that should match when they appear inside a segment (conservative).
var adminPathTokenContains = map[string]struct{}{
	"admin":      {},
	"impersonat": {},
	"superuser":  {},
	"backoffice": {},
}

var adminPathSubstrings = []string{
	"/admin/",
	"/internal/",
	"/manage/users",
	"/user/promote",
	"/users/promote",
	"/role/assign",
	"/roles/assign",
	"/permissions/grant",
	"/audit/export",
	"/settings/users",
}

// hasAdminBodyMarker looks for admin/privilege markers in a JSON or text body.
// This is a conservative heuristic used only in combination with the BFLA rule.
func hasAdminBodyMarker(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	// JSON path: look for role/is_admin/admin/permissions keys with privileged values.
	if v, ok := parseJSON(trimmed); ok {
		return jsonHasAdminMarker(v)
	}
	// Text fallback: look for explicit markers.
	lower := strings.ToLower(string(trimmed))
	markers := []string{
		`"role":"admin"`,
		`"role": "admin"`,
		`"is_admin":true`,
		`"is_admin": true`,
		`"admin":true`,
		`"admin": true`,
		`"privileged":true`,
		`"privileged": true`,
		`"scope":"admin"`,
		`"scope": "admin"`,
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func jsonHasAdminMarker(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			kn := normalizeKey(k)
			switch kn {
			case "role", "roles", "scope", "scopes":
				if valueIsAdminish(val) {
					return true
				}
			case "is_admin", "isadmin", "admin", "privileged", "is_superuser", "issuperuser", "is_staff", "isstaff":
				if valueIsTrueOrAdminish(val) {
					return true
				}
			case "permissions", "permission", "privileges":
				if valueIsAdminish(val) {
					return true
				}
			}
			if jsonHasAdminMarker(val) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if jsonHasAdminMarker(item) {
				return true
			}
		}
	}
	return false
}

func valueIsAdminish(v any) bool {
	switch t := v.(type) {
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		switch s {
		case "admin", "administrator", "superuser", "root", "staff", "operator", "owner", "privileged", "all", "*", "write:admin", "admin:write":
			return true
		}
		return strings.Contains(s, "admin") || strings.Contains(s, "superuser")
	case []any:
		for _, item := range t {
			if valueIsAdminish(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range t {
			if valueIsAdminish(item) {
				return true
			}
		}
	}
	return false
}

func valueIsTrueOrAdminish(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "true" || s == "1" || valueIsAdminish(v)
	case json.Number:
		return t.String() == "1"
	case float64:
		return t == 1
	}
	return false
}

func looksLikeAuthFailure(ex exchange) bool {
	// Guard against 200-with-login-page / error payloads.
	if ex.Status == http.StatusUnauthorized || ex.Status == http.StatusForbidden {
		return true
	}
	ct := strings.ToLower(ex.Header.Get("Content-Type"))
	bodyLower := strings.ToLower(string(ex.Body))
	// Very explicit auth-failure phrases in JSON/text bodies.
	authMarkers := []string{
		"unauthorized", "unauthenticated", "forbidden", "access denied",
		"login required", "not logged in", "invalid token", "missing token",
	}
	hits := 0
	for _, m := range authMarkers {
		if strings.Contains(bodyLower, m) {
			hits++
		}
	}
	if hits >= 2 {
		return true
	}
	// A small JSON error with just {"error":"unauthorized"} style.
	if strings.Contains(ct, "json") && hits >= 1 && len(bytes.TrimSpace(ex.Body)) < 256 {
		return true
	}
	return false
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.Evidence < b.Evidence
	})
}
