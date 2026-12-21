package logicfuzz

// runner.go - the stateful HTTP sequence runner.
//
// It executes the OpenAPI sequence in order over one session: the auth step
// captures a token, setup steps capture created ids, path parameters bind to
// those values, and the financial step is then attacked with the deterministic
// mutators from invariants.go (boundary arithmetic, idempotency replay,
// cross-account pollution, state-machine skipping).
//
// Every request goes through a Doer - the scanner Guard in the CLI - so scope,
// rate, budget, intrusive and dry-run policy apply before a byte is sent. The
// runner itself never dials, never follows a redirect into another host and
// never treats a non-2xx as a vulnerability.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/finding"
)

// Doer sends one request. *scanner.Guard satisfies it.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// RunnerConfig configures one stateful run.
type RunnerConfig struct {
	BaseURL string
	Steps   []Step
	Doer    Doer
	Timeout time.Duration
	// Replay is the number of identical concurrent requests in the
	// idempotency test (default 6).
	Replay int
	// MaxRequests bounds everything the runner sends (default 240).
	MaxRequests int
	// Log, when set, receives one line per executed step.
	Log io.Writer
}

// RunResult is the outcome of a stateful run.
type RunResult struct {
	BaseURL  string            `json:"base_url"`
	Steps    int               `json:"steps"`
	Executed int               `json:"executed"`
	Requests int               `json:"requests"`
	Skipped  []string          `json:"skipped,omitempty"`
	Findings []finding.Finding `json:"findings"`
}

// session is the mutable state captured from responses.
type session struct {
	values map[string]string
	token  string
}

func newSession() *session { return &session{values: map[string]string{}} }

func (s *session) get(key string) string {
	if s.values == nil {
		return ""
	}
	return s.values[key]
}

func (s *session) set(key, value string) {
	if s.values == nil {
		s.values = map[string]string{}
	}
	if key != "" && value != "" {
		s.values[key] = value
	}
}

// runner is the per-run state.
type runner struct {
	cfg     RunnerConfig
	sess    *session
	res     RunResult
	sent    int
	finding int
}

// RunSequence executes the sequence and the financial mutators.
func RunSequence(cfg RunnerConfig) RunResult {
	r := &runner{cfg: cfg, sess: newSession()}
	r.res = RunResult{BaseURL: cfg.BaseURL, Steps: len(cfg.Steps)}
	if cfg.Replay <= 0 {
		r.cfg.Replay = 6
	}
	if cfg.MaxRequests <= 0 {
		r.cfg.MaxRequests = 240
	}
	if cfg.Timeout <= 0 {
		r.cfg.Timeout = 10 * time.Second
	}

	for _, step := range cfg.Steps {
		r.runStep(step)
	}
	for _, idx := range FinancialSteps(cfg.Steps) {
		if idx < len(cfg.Steps) {
			r.mutateFinancial(cfg.Steps[idx])
		}
	}
	return r.res
}

// budgetLeft reports whether one more request may be sent.
func (r *runner) budgetLeft() bool { return r.sent < r.cfg.MaxRequests }

func (r *runner) logf(format string, args ...any) {
	if r.cfg.Log != nil {
		_, _ = fmt.Fprintf(r.cfg.Log, format+"\n", args...)
	}
}

// runStep sends one operation and captures its response state.
func (r *runner) runStep(step Step) {
	op := step.Operation
	req, err := r.buildRequest(op, step.Bindings, nil, true)
	if err != nil {
		r.res.Skipped = append(r.res.Skipped, fmt.Sprintf("%s %s: %v", op.Method, op.Path, err))
		return
	}
	status, body, err := r.send(req)
	if err != nil {
		r.res.Skipped = append(r.res.Skipped, fmt.Sprintf("%s %s: %v", op.Method, op.Path, err))
		return
	}
	if status < 200 || status >= 300 {
		r.res.Skipped = append(r.res.Skipped, fmt.Sprintf("%s %s: HTTP %d", op.Method, op.Path, status))
		return
	}
	r.res.Executed++
	r.capture(op, body)
	r.logf("%s %s -> %d", op.Method, op.Path, status)
}

// capture stores the id/token-like response fields in the session.
func (r *runner) capture(op Operation, body []byte) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return
	}
	for _, f := range op.ResponseFields {
		if v, ok := m[f]; ok {
			if str := scalarString(v); str != "" {
				r.sess.set(f, str)
			}
		}
	}
	for _, k := range []string{"access_token", "token", "id_token", "jwt"} {
		if v, ok := m[k].(string); ok && v != "" {
			r.sess.token = v
			r.sess.set(k, v)
		}
	}
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprintf("%v", x)
	case bool:
		return fmt.Sprintf("%v", x)
	}
	return ""
}

// buildRequest renders one operation into an HTTP request. bodyOverride is
// merged into the generated JSON body; auth=false drops the session token.
func (r *runner) buildRequest(op Operation, bindings map[string]string, bodyOverride map[string]any, auth bool) (*http.Request, error) {
	path := op.Path
	for _, p := range op.PathParams {
		value := ""
		if key := bindings[p]; key != "" {
			value = r.sess.get(key)
		}
		if value == "" {
			value = r.sess.get(p)
		}
		if value == "" {
			value = "1"
		}
		path = strings.ReplaceAll(path, "{"+p+"}", url.PathEscape(value))
	}
	target := strings.TrimRight(r.cfg.BaseURL, "/") + path
	if len(op.QueryParams) > 0 {
		q := url.Values{}
		for _, name := range op.QueryParams {
			v := firstNonEmpty(r.sess.get(name), r.sess.get("id"), "1")
			q.Set(name, v)
		}
		target += "?" + q.Encode()
	}

	var reader io.Reader
	if len(op.BodyFields) > 0 || bodyOverride != nil {
		body := r.defaultBody(op)
		for k, v := range bodyOverride {
			body[k] = v
		}
		raw, err := json.Marshal(body) // map keys are sorted: deterministic bytes
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(op.Method, target, reader) // #nosec G107 -- the target is the operator's authorized scope, checked by the Guard before any dial
	if err != nil {
		return nil, err
	}
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if auth && op.Auth && r.sess.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.sess.token)
	}
	return req, nil
}

// defaultBody fills the schema fields with deterministic values: ids come from
// the session, amounts are a baseline unit, everything else is typed.
func (r *runner) defaultBody(op Operation) map[string]any {
	body := map[string]any{}
	for _, f := range op.BodyFields {
		switch {
		case isAmountLike(f.Name):
			body[f.Name] = amountValue(f.Type, "1.00")
		case isIDLike(f.Name):
			body[f.Name] = firstNonEmpty(r.sess.get(f.Name), r.sess.get("id"), "1")
		case isTokenLike(f.Name):
			body[f.Name] = "sift-probe-token"
		default:
			switch strings.ToLower(f.Type) {
			case "integer", "number":
				body[f.Name] = 1
			case "boolean":
				body[f.Name] = true
			case "array":
				body[f.Name] = []any{}
			case "object":
				body[f.Name] = map[string]any{}
			default:
				body[f.Name] = "sift-" + f.Name
			}
		}
	}
	return body
}

// send performs one guarded request.
func (r *runner) send(req *http.Request) (int, []byte, error) {
	if !r.budgetLeft() {
		return 0, nil, fmt.Errorf("request budget exhausted")
	}
	r.sent++
	r.res.Requests++
	resp, err := r.cfg.Doer.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// addFinding records one finding with a deterministic id.
func (r *runner) addFinding(f finding.Finding) {
	r.finding++
	f.ID = fmt.Sprintf("logicfuzz-%02d", r.finding)
	f.Source = "logicfuzz"
	r.res.Findings = append(r.res.Findings, f)
}

// mutateFinancial attacks one financial operation after the sequence ran.
func (r *runner) mutateFinancial(step Step) {
	op := step.Operation

	// 1. State-machine skipping: the money action must never run without a
	//    session, whatever the prerequisites were.
	if op.Auth && r.budgetLeft() {
		req, err := r.buildRequest(op, step.Bindings, nil, false)
		if err == nil {
			if status, body, err := r.send(req); err == nil && status >= 200 && status < 300 {
				r.addFinding(finding.Finding{
					Severity: "high", Title: "Financial action accepted without authentication",
					Description: "The money-moving endpoint answered a request with no session token.",
					Impact:      "An unauthenticated caller can trigger the financial action.",
					Confidence:  finding.ConfidenceVerified, CWE: "CWE-306",
					Location:    op.Method + " " + op.Path,
					Evidence:    fmt.Sprintf("no Authorization header -> HTTP %d: %s", status, snippet(body)),
					Remediation: "Require a valid session on the financial endpoint and re-check ownership server-side.",
				})
			}
		}
	}

	// 2. Boundary arithmetic: a server that accepts a negative, zero-precision
	//    or overflowing amount has a business-logic flaw, not a parser quirk.
	for _, amount := range BoundaryAmounts() {
		for _, field := range op.AmountFields {
			if !r.budgetLeft() {
				return
			}
			req, err := r.buildRequest(op, step.Bindings, map[string]any{field: amountValue(fieldType(op, field), amount)}, true)
			if err != nil {
				continue
			}
			status, body, err := r.send(req)
			if err != nil || status < 200 || status >= 300 {
				continue
			}
			sev, why := dangerousAmount(amount, body)
			if sev == "" {
				continue
			}
			r.addFinding(finding.Finding{
				Severity: sev, Title: fmt.Sprintf("Boundary amount %s accepted by the financial action", amount),
				Description: "The endpoint processed " + field + "=" + amount + " with a 2xx response: " + why,
				Impact:      "Arithmetic edge cases can mint money, wrap balances or drift fractions of a unit.",
				Confidence:  finding.ConfidenceHeuristic, CWE: "CWE-840",
				Location:    op.Method + " " + op.Path,
				Evidence:    fmt.Sprintf("%s=%s -> HTTP %d: %s", field, amount, status, snippet(body)),
				Remediation: "Validate the amount server-side: positive, scale-bounded decimal, within the account limit.",
			})
		}
	}

	// 3. Idempotency replay: the same Idempotency-Key from concurrent clients
	//    must charge once. Two distinct transaction ids prove it charged twice.
	if op.Method == "POST" && r.budgetLeft() {
		r.replayFinancial(step)
	}

	// 4. Cross-account parameter pollution: the body must not override the
	//    session's identity.
	account := firstNonEmpty(r.sess.get("account_id"), r.sess.get("id"))
	currency := firstNonEmpty(r.sess.get("currency"), "UZS")
	if account == "" {
		return
	}
	for _, c := range CrossAccountCases(account, currency) {
		if !r.budgetLeft() {
			return
		}
		req, err := r.buildRequest(op, step.Bindings, map[string]any{c.Field: c.RequestValue}, true)
		if err != nil {
			continue
		}
		status, body, err := r.send(req)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		// Only when the server echoes the injected identity back: that means
		// it used the body value, not the session's.
		if !bytes.Contains(body, []byte(c.RequestValue)) {
			continue
		}
		r.addFinding(finding.Finding{
			Severity: "high", Title: "Cross-account identity accepted from the request body",
			Description: c.Why + "; the response echoed the injected value.",
			Impact:      "One customer can act on another customer's account by editing the body.",
			Confidence:  finding.ConfidenceHeuristic, CWE: "CWE-639",
			Location:    op.Method + " " + op.Path,
			Evidence:    fmt.Sprintf("%s=%s -> HTTP %d: %s", c.Field, c.RequestValue, status, snippet(body)),
			Remediation: "Derive the owner from the authenticated session; never trust body ids.",
		})
	}
}

// replayFinancial sends the same request concurrently with one Idempotency-Key.
func (r *runner) replayFinancial(step Step) {
	op := step.Operation
	key := "sift-replay-" + fmt.Sprintf("%08x", hashOf(op.Method+op.Path))
	n := r.cfg.Replay
	if r.sent+n > r.cfg.MaxRequests {
		n = r.cfg.MaxRequests - r.sent
	}
	if n < 2 {
		return
	}
	results := make([]struct {
		status int
		body   []byte
	}, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		req, err := r.buildRequest(op, step.Bindings, nil, true)
		if err != nil {
			continue
		}
		req.Header.Set("Idempotency-Key", key)
		r.sent++
		r.res.Requests++
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := r.cfg.Doer.Do(req)
			if err != nil {
				return
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			results[i].status = resp.StatusCode
			results[i].body = body
		}(i)
	}
	wg.Wait()

	ids := map[string]bool{}
	okCount := 0
	for _, res := range results {
		if res.status < 200 || res.status >= 300 {
			continue
		}
		okCount++
		var m map[string]any
		if json.Unmarshal(res.body, &m) != nil {
			continue
		}
		for _, f := range op.ResponseFields {
			if v := scalarString(m[f]); v != "" {
				ids[f+"="+v] = true
			}
		}
	}
	if len(ids) <= 1 {
		return
	}
	sortedIDs := make([]string, 0, len(ids))
	for id := range ids {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	r.addFinding(finding.Finding{
		Severity: "high", Title: "Idempotency key not enforced: one request charged several times",
		Description: fmt.Sprintf("%d concurrent identical requests with one Idempotency-Key returned %d distinct transaction identities.", okCount, len(ids)),
		Impact:      "A retried or replayed transfer can debit the account more than once.",
		Confidence:  finding.ConfidenceVerified, CWE: "CWE-837",
		Location:    op.Method + " " + op.Path,
		Evidence:    fmt.Sprintf("Idempotency-Key %s -> %s", key, strings.Join(sortedIDs, ", ")),
		Remediation: "Persist the Idempotency-Key with the operation result and return the stored result on replay.",
	})
}

// dangerousAmount classifies an accepted boundary amount: it returns a
// severity and why, or "" when the accepted value is not a flaw.
func dangerousAmount(amount string, body []byte) (severity, why string) {
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "error") || strings.Contains(lower, "insufficient") ||
		strings.Contains(lower, "invalid") || strings.Contains(lower, "rejected") {
		return "", ""
	}
	switch amount {
	case "-100.00":
		return "high", "a negative amount was processed"
	case "9223372036854775807", "9223372036854775808":
		return "high", "an int64-overflow amount was processed"
	case "0.0001", "0.005":
		if bytes.Contains(body, []byte(amount)) {
			return "medium", "a sub-cent amount survived without rounding"
		}
	case "0.00":
		if bytes.Contains(body, []byte(`"0.00"`)) || bytes.Contains(body, []byte(`:0.00`)) {
			return "medium", "a zero amount was recorded as a transfer"
		}
	}
	return "", ""
}

// fieldType returns a body field's schema type.
func fieldType(op Operation, name string) string {
	for _, f := range op.BodyFields {
		if f.Name == name {
			return f.Type
		}
	}
	return ""
}

// amountValue renders an amount as the schema expects it: a JSON number for
// numeric fields (so an overflow test really is an overflow on the wire) and
// the exact string otherwise.
func amountValue(typ, amount string) any {
	switch strings.ToLower(typ) {
	case "number", "integer":
		return json.Number(amount)
	}
	return amount
}

// hashOf is a small FNV-1a used for deterministic finding/evidence labels.
func hashOf(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// snippet trims a response body for evidence.
func snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
