// Package bizlogic probes the business logic of financial APIs: amount and
// currency manipulation, multi-step workflow bypass, and OTP/rate-limit
// evasion through header spoofing and parameter pollution.
//
// Every probe is differential and conservative: a mutation is a finding only
// when the server answers 2xx AND the response shows the mutation was
// accepted (a success marker, or the mutated amount echoed back). A server
// that rejects a negative amount with 400 is never flagged.
package bizlogic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Endpoint is one parameterized request.
type Endpoint struct {
	Name   string `yaml:"name" json:"name"`
	Method string `yaml:"method" json:"method"`
	URL    string `yaml:"url" json:"url"`
	// Currency is the account's legitimate currency substituted into
	// {{currency}} for ordinary probes; the mismatch probe uses another one.
	Currency     string            `yaml:"currency" json:"currency"`
	Headers      map[string]string `yaml:"headers" json:"headers"`
	BodyTemplate string            `yaml:"body_template" json:"body_template"`
}

// defaultCurrency is used when Endpoint.Currency is empty.
const defaultCurrency = "USD"

// Config tunes the probes.
type Config struct {
	Client  *http.Client
	Timeout time.Duration
	MaxBody int64
}

// Finding is one confirmed issue.
type Finding struct {
	Probe       string `json:"probe"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// Report is the outcome of one probe family.
type Report struct {
	Probes   int       `json:"probes"`
	Findings []Finding `json:"findings"`
}

const (
	defaultTimeout = 10 * time.Second
	defaultMaxBody = 512 << 10
)

func (c Config) withDefaults() Config {
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	if c.MaxBody <= 0 {
		c.MaxBody = defaultMaxBody
	}
	return c
}

type response struct {
	status int
	body   []byte
}

func (c Config) do(ctx context.Context, method, url string, headers map[string]string, body string) (response, error) {
	if method == "" {
		method = http.MethodGet
	}
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return response{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody))
	if err != nil {
		return response{}, err
	}
	return response{status: resp.StatusCode, body: raw}, nil
}

func ok(r response) bool { return r.status >= 200 && r.status < 300 }

// accepted reports whether a 2xx response shows the mutation was taken as a
// real operation: a success marker, or the mutated amount echoed back.
func accepted(r response, mutated string) bool {
	if !ok(r) {
		return false
	}
	low := strings.ToLower(string(r.body))
	for _, marker := range []string{`"success":true`, `"status":"ok"`, `"status":"success"`, `"status":"completed"`, `"result":"ok`} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return mutated != "" && strings.Contains(string(r.body), mutated)
}

// --- amount and currency manipulation ---

// amountMutation is one hostile amount/currency pair.
type amountMutation struct {
	name     string
	amount   string
	currency string // "" keeps the template's currency
}

var amountMutations = []amountMutation{
	{"negative-amount", "-100.00", ""},
	{"sub-cent-precision", "0.0001", ""},
	{"integer-overflow", "99999999999999", ""},
	{"currency-mismatch", "100.00", "UZS"},
}

// RunAmountProbes sends each hostile amount through the endpoint template and
// reports the ones the server accepted.
func RunAmountProbes(ctx context.Context, cfg Config, ep Endpoint) (*Report, error) {
	cfg = cfg.withDefaults()
	if !strings.Contains(ep.BodyTemplate, "{{amount}}") {
		return nil, fmt.Errorf("bizlogic: %s: body template has no {{amount}} placeholder", ep.Name)
	}
	if ep.URL == "" {
		return nil, errors.New("bizlogic: endpoint URL is empty")
	}
	rep := &Report{}
	for _, m := range amountMutations {
		if m.currency != "" && !strings.Contains(ep.BodyTemplate, "{{currency}}") {
			continue
		}
		currency := ep.Currency
		if currency == "" {
			currency = defaultCurrency
		}
		if m.currency != "" {
			currency = m.currency
		}
		body := strings.ReplaceAll(ep.BodyTemplate, "{{amount}}", m.amount)
		body = strings.ReplaceAll(body, "{{currency}}", currency)
		resp, err := cfg.do(ctx, ep.Method, ep.URL, ep.Headers, body)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: %s: %w", ep.Name, err)
		}
		rep.Probes++
		if !accepted(resp, m.amount) {
			continue
		}
		rep.Findings = append(rep.Findings, Finding{
			Probe:       "amount-" + m.name,
			Severity:    "high",
			Title:       "Server accepted a manipulated amount (" + m.name + ")",
			Evidence:    fmt.Sprintf("request amount=%s currency=%s -> HTTP %d, body: %s", m.amount, fallback(m.currency, "template"), resp.status, excerpt(resp.body)),
			Remediation: "Validate amounts server-side against the signed order/total: reject negative, non-cent-aligned, out-of-range values, and bind the currency to the account.",
		})
	}
	sortedFindings(rep)
	return rep, nil
}

// --- multi-step workflow bypass ---

// FlowStep is one step of a payment flow.
type FlowStep struct {
	Name    string            `yaml:"name" json:"name"`
	Method  string            `yaml:"method" json:"method"`
	URL     string            `yaml:"url" json:"url"`
	Headers map[string]string `yaml:"headers" json:"headers"`
	Body    string            `yaml:"body" json:"body"`
}

// Flow is a multi-step payment workflow (create -> otp_verify -> commit).
type Flow struct {
	Name  string     `yaml:"name" json:"name"`
	Steps []FlowStep `yaml:"steps" json:"steps"`
}

// ParseFlow parses and validates a YAML flow document.
func ParseFlow(raw []byte) (*Flow, error) {
	var f Flow
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("bizlogic: parse flow: %w", err)
	}
	if len(f.Steps) == 0 {
		return nil, errors.New("bizlogic: flow has no steps")
	}
	seen := map[string]bool{}
	for i, st := range f.Steps {
		if strings.TrimSpace(st.Name) == "" {
			return nil, fmt.Errorf("bizlogic: flow step %d has no name", i)
		}
		if seen[st.Name] {
			return nil, fmt.Errorf("bizlogic: duplicate flow step %q", st.Name)
		}
		seen[st.Name] = true
		if strings.TrimSpace(st.URL) == "" {
			return nil, fmt.Errorf("bizlogic: flow step %q has no url", st.Name)
		}
	}
	return &f, nil
}

// sensitiveStep reports whether a step name suggests it finalizes money or
// must only run after a verification step.
func sensitiveStep(name string) bool {
	n := strings.ToLower(name)
	for _, tok := range []string{"commit", "confirm", "execute", "finalize", "transfer", "pay", "withdraw", "approve"} {
		if strings.Contains(n, tok) {
			return true
		}
	}
	return false
}

// RunFlowProbes runs the flow in order, replays each later step directly
// (step skipping) and repeats mutating steps (state replay).
//
// Order matters: the step-skip attempts run BEFORE the ordered flow, so
// server-side state (session cookies, verified flags) set by earlier steps
// cannot make a skipped step look successful. The ordered flow then supplies
// the comparison statuses, and the replay test runs last on mutating methods.
func RunFlowProbes(ctx context.Context, cfg Config, flow *Flow) (*Report, error) {
	cfg = cfg.withDefaults()
	rep := &Report{}

	// 1. Step skipping: call each later step without its predecessors.
	skips := make([]response, len(flow.Steps))
	for i := 1; i < len(flow.Steps); i++ {
		st := flow.Steps[i]
		resp, err := cfg.do(ctx, st.Method, st.URL, st.Headers, st.Body)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: flow %s step %s: %w", flow.Name, st.Name, err)
		}
		skips[i] = resp
		rep.Probes++
	}

	// 2. The ordered flow: baseline statuses.
	baseline := make([]response, len(flow.Steps))
	for i, st := range flow.Steps {
		resp, err := cfg.do(ctx, st.Method, st.URL, st.Headers, st.Body)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: flow %s step %s: %w", flow.Name, st.Name, err)
		}
		baseline[i] = resp
		rep.Probes++
	}

	for i := 1; i < len(flow.Steps); i++ {
		st := flow.Steps[i]
		if ok(skips[i]) && sensitiveStep(st.Name) {
			rep.Findings = append(rep.Findings, Finding{
				Probe:       "workflow-step-skip",
				Severity:    "high",
				Title:       fmt.Sprintf("Step %q succeeded without its predecessors", st.Name),
				Evidence:    fmt.Sprintf("direct call before the flow -> HTTP %d (ordered flow gave %d for this step), body: %s", skips[i].status, baseline[i].status, excerpt(skips[i].body)),
				Remediation: "Bind each step to server-side flow state (a single-use, step-scoped token) and refuse a step whose predecessors did not complete.",
			})
		}
	}

	// 3. State replay on mutating steps.
	for _, st := range flow.Steps {
		if !mutating(st.Method) {
			continue
		}
		first, err := cfg.do(ctx, st.Method, st.URL, st.Headers, st.Body)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: flow %s step %s: %w", flow.Name, st.Name, err)
		}
		second, err := cfg.do(ctx, st.Method, st.URL, st.Headers, st.Body)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: flow %s step %s: %w", flow.Name, st.Name, err)
		}
		rep.Probes += 2
		if ok(first) && ok(second) && !bytes.Equal(first.body, second.body) {
			rep.Findings = append(rep.Findings, Finding{
				Probe:       "workflow-state-replay",
				Severity:    "high",
				Title:       fmt.Sprintf("Step %q accepted a replay with a different result", st.Name),
				Evidence:    fmt.Sprintf("first HTTP %d, replay HTTP %d; bodies differ (first: %s / replay: %s)", first.status, second.status, excerpt(first.body), excerpt(second.body)),
				Remediation: "Make each step idempotent and single-use: a nonce consumed on first success, and a repeated call must return the same result or 409.",
			})
		}
	}
	sortedFindings(rep)
	return rep, nil
}

// mutating reports whether a method changes server state.
func mutating(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// --- OTP and rate-limit evasion ---

// spoofHeaders are the headers attackers use to pretend a request comes from
// another network position (and thus another rate-limit bucket).
var spoofHeaders = []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP"}

// RunOTPProbes checks whether an invalid OTP is accepted when a spoofed header
// or a polluted parameter is present.
func RunOTPProbes(ctx context.Context, cfg Config, ep Endpoint) (*Report, error) {
	cfg = cfg.withDefaults()
	if !strings.Contains(ep.BodyTemplate, "{{otp}}") {
		return nil, fmt.Errorf("bizlogic: %s: body template has no {{otp}} placeholder", ep.Name)
	}
	if ep.URL == "" {
		return nil, errors.New("bizlogic: endpoint URL is empty")
	}
	invalid := "000000"
	rep := &Report{}

	// Baseline: an invalid OTP with no tricks. If even that is accepted the
	// OTP check itself is broken.
	baseBody := strings.ReplaceAll(ep.BodyTemplate, "{{otp}}", invalid)
	base, err := cfg.do(ctx, ep.Method, ep.URL, ep.Headers, baseBody)
	if err != nil {
		return nil, fmt.Errorf("bizlogic: %s: %w", ep.Name, err)
	}
	rep.Probes++
	if accepted(base, "") {
		rep.Findings = append(rep.Findings, Finding{
			Probe:       "otp-not-validated",
			Severity:    "critical",
			Title:       "Invalid OTP accepted without any evasion",
			Evidence:    fmt.Sprintf("otp=%s -> HTTP %d, body: %s", invalid, base.status, excerpt(base.body)),
			Remediation: "Validate the OTP server-side (single use, expiry, attempt limit) before any state change.",
		})
	}
	baselineRejected := !ok(base)

	for _, h := range spoofHeaders {
		headers := map[string]string{}
		for k, v := range ep.Headers {
			headers[k] = v
		}
		headers[h] = "127.0.0.1"
		resp, err := cfg.do(ctx, ep.Method, ep.URL, headers, baseBody)
		if err != nil {
			return nil, fmt.Errorf("bizlogic: %s: %w", ep.Name, err)
		}
		rep.Probes++
		if baselineRejected && accepted(resp, "") {
			rep.Findings = append(rep.Findings, Finding{
				Probe:       "otp-header-spoof",
				Severity:    "high",
				Title:       fmt.Sprintf("Invalid OTP accepted with %s: 127.0.0.1", h),
				Evidence:    fmt.Sprintf("otp=%s with %s -> HTTP %d, body: %s", invalid, h, resp.status, excerpt(resp.body)),
				Remediation: "Never derive trust or rate-limit buckets from client-supplied forwarding headers; use the socket peer address.",
			})
		}
	}

	// Parameter pollution: the OTP appears twice, and a case variant is added.
	polluted := strings.ReplaceAll(ep.BodyTemplate, "{{otp}}", invalid+`","otp":"`+invalid+`","Otp":"`+invalid)
	resp, err := cfg.do(ctx, ep.Method, ep.URL, ep.Headers, polluted)
	if err != nil {
		return nil, fmt.Errorf("bizlogic: %s: %w", ep.Name, err)
	}
	rep.Probes++
	if baselineRejected && accepted(resp, "") {
		rep.Findings = append(rep.Findings, Finding{
			Probe:       "otp-parameter-pollution",
			Severity:    "high",
			Title:       "Invalid OTP accepted with duplicated/case-variant parameters",
			Evidence:    fmt.Sprintf("duplicated otp/otp/Otp -> HTTP %d, body: %s", resp.status, excerpt(resp.body)),
			Remediation: "Reject duplicated parameters and canonicalize names before parsing; take exactly one OTP value.",
		})
	}
	sortedFindings(rep)
	return rep, nil
}

func fallback(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// excerpt is a bounded, single-line rendering of a response body.
func excerpt(b []byte) string {
	const max = 240
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return strconv.Quote(s)
}

// sortedFindings keeps reports deterministic for callers that serialize them.
func sortedFindings(rep *Report) {
	sort.Slice(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].Probe != rep.Findings[j].Probe {
			return rep.Findings[i].Probe < rep.Findings[j].Probe
		}
		return rep.Findings[i].Evidence < rep.Findings[j].Evidence
	})
}
