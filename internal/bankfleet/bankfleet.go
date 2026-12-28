// Package bankfleet models a bank's microservice fleet: the five services a
// banking platform runs, the posture of each one, and a bounded read-only
// audit.
//
// # Posture is evidence, never decoration
//
// The console states its own rule: unknown values render as a dash, never as a
// fabricated pass. A service's assurance grade therefore comes from one of two
// real sources - the latest certificate that names its endpoint, or the last
// fleet audit - and is "-" otherwise. Shield policy status is the published
// gateway snapshot, DLP is the outcome of the last audit (or ARMED when the
// engine exists but has not run).
//
// # The audit is read-only
//
// Audit issues one GET per configured service (a health endpoint, bounded by a
// timeout and a response cap), scans the body with bankdlp and derives a grade
// from what leaked. It never sends a mutation and never follows a redirect
// into a spend path.
package bankfleet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// Service is one registered bank microservice.
type Service struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // oauth2, iso8583, graphql, payments, fapi
	Endpoint string `json:"endpoint,omitempty"`
}

// defaultServices is the registry the console shows when nothing is
// configured. The ids are stable: certificates and audit results are keyed by
// them.
var defaultServices = []Service{
	{ID: "auth-gateway", Name: "Auth & OAuth2 Gateway", Kind: "oauth2"},
	{ID: "card-iso8583", Name: "Card Processing ISO-8583", Kind: "iso8583"},
	{ID: "mobile-graphql", Name: "Mobile GraphQL API", Kind: "graphql"},
	{ID: "transfers", Name: "Transfers & Payments", Kind: "payments"},
	{ID: "openbanking-fapi", Name: "Open Banking FAPI", Kind: "fapi"},
}

// DefaultRegistry returns a copy of the built-in fleet.
func DefaultRegistry() []Service {
	out := make([]Service, len(defaultServices))
	copy(out, defaultServices)
	return out
}

// LoadRegistry merges endpoints from a JSON registry file onto the defaults.
// An entry with an unknown id is appended, so a deployment can add a service
// without a new Sift release. A missing file is not an error: the defaults are
// returned unconfigured.
func LoadRegistry(path string) ([]Service, error) {
	reg := DefaultRegistry()
	if strings.TrimSpace(path) == "" {
		return reg, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-selected config path.
	if err != nil {
		if os.IsNotExist(err) {
			return reg, nil
		}
		return nil, err
	}
	var in []Service
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("bankfleet: parse registry: %w", err)
	}
	index := map[string]int{}
	for i, s := range reg {
		index[s.ID] = i
	}
	for _, s := range in {
		if strings.TrimSpace(s.ID) == "" {
			continue
		}
		if i, ok := index[s.ID]; ok {
			if strings.TrimSpace(s.Endpoint) != "" {
				reg[i].Endpoint = strings.TrimSpace(s.Endpoint)
			}
			continue
		}
		reg = append(reg, s)
		index[s.ID] = len(reg) - 1
	}
	return reg, nil
}

// Signals is what the console already knows when it evaluates posture.
type Signals struct {
	// ShieldRunning and ShieldPolicies come from the gateway status file.
	ShieldRunning  bool
	ShieldMode     string
	ShieldPolicies int
	// Certificates are the sealed certificate summaries (newest first order
	// is not assumed; the best matching grade wins).
	Certificates []CertificateSignal
	// AuditResults are the per-service results of the last fleet audit.
	AuditResults map[string]AuditResult
	// DLPMatches is the last audit's DLP hit count per service id.
	DLPMatches map[string]int
	// Probes are the live read-only probe results of this request (never
	// cached): they fill a grade only when no audit or certificate exists,
	// and always contribute their transport/header evidence.
	Probes map[string]AuditResult
}

// CertificateSignal is the slice of a sealed certificate the fleet needs.
type CertificateSignal struct {
	Target   string
	Grade    string
	Status   string // VALID, REVOKED, EXPIRED, ...
	SignedAt string
}

// Posture is one rendered row of the fleet matrix.
type Posture struct {
	Service
	Grade  string `json:"grade"`  // A+..F, or "-" when never assessed
	Shield string `json:"shield"` // ACTIVE (n policies) / STANDBY
	DLP    string `json:"dlp"`    // CLEAN / FINDINGS / ARMED
	Status string `json:"status"` // READY / DEGRADED / UNCONFIGURED
	// Evidence names where the grade came from, so a reader can check it.
	Evidence string `json:"evidence,omitempty"`
	// TLS, Headers and Live are the live probe evidence for this row
	// ("TLS 1.3 · TLS_AES_128_GCM_SHA256", "4/6 security headers").
	TLS     string `json:"tls,omitempty"`
	Headers string `json:"headers,omitempty"`
	Live    bool   `json:"live,omitempty"`
}

// hostOf extracts a comparable host:port from a target URL.
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return strings.ToLower(u.Host)
}

// certFor finds the best certificate for a service endpoint: the newest
// non-revoked, non-expired one, else the newest any.
func certFor(endpoint string, certs []CertificateSignal) (CertificateSignal, bool) {
	host := hostOf(endpoint)
	if host == "" {
		return CertificateSignal{}, false
	}
	var best CertificateSignal
	found := false
	for _, c := range certs {
		if hostOf(c.Target) != host {
			continue
		}
		if !found {
			best, found = c, true
			continue
		}
		goodC := !strings.EqualFold(c.Status, "REVOKED") && !strings.EqualFold(c.Status, "EXPIRED")
		goodBest := !strings.EqualFold(best.Status, "REVOKED") && !strings.EqualFold(best.Status, "EXPIRED")
		switch {
		case goodC && !goodBest:
			best = c
		case goodC == goodBest && c.SignedAt > best.SignedAt:
			best = c
		}
	}
	return best, found
}

// Evaluate computes one posture row per service.
func Evaluate(reg []Service, sig Signals) []Posture {
	out := make([]Posture, 0, len(reg))
	shield := "STANDBY"
	if sig.ShieldRunning {
		shield = "ACTIVE"
		if sig.ShieldPolicies > 0 {
			shield = fmt.Sprintf("ACTIVE · %d policies", sig.ShieldPolicies)
		}
		if strings.TrimSpace(sig.ShieldMode) != "" {
			shield += " · " + strings.ToUpper(sig.ShieldMode)
		}
	}
	for _, svc := range reg {
		row := Posture{Service: svc, Grade: "-", Shield: shield, DLP: "ARMED", Status: "UNCONFIGURED"}
		if res, ok := sig.AuditResults[svc.ID]; ok && res.Grade != "" {
			row.Grade = res.Grade
			row.Evidence = "fleet audit"
			if sig.DLPMatches[svc.ID] > 0 {
				row.DLP = "FINDINGS"
			} else if res.Reachable {
				row.DLP = "CLEAN"
			}
		} else if c, ok := certFor(svc.Endpoint, sig.Certificates); ok {
			row.Grade = strings.TrimSpace(c.Grade)
			if row.Grade == "" {
				row.Grade = "-"
			}
			row.Evidence = "certificate " + strings.TrimSpace(c.SignedAt)
			if strings.EqualFold(c.Status, "REVOKED") || strings.EqualFold(c.Status, "EXPIRED") {
				row.Status = "DEGRADED"
			}
		}
		if probe, ok := sig.Probes[svc.ID]; ok {
			if probe.TLSVersion != "" {
				row.TLS = probe.TLSVersion
				if probe.TLSCipher != "" {
					row.TLS += " · " + probe.TLSCipher
				}
			}
			if n := len(probe.SecurityHeaders) + len(probe.MissingHeaders); n > 0 {
				row.Headers = fmt.Sprintf("%d/%d security headers", len(probe.SecurityHeaders), n)
			}
			row.Live = probe.Reachable
			// A live probe is the last-resort evidence: it fills a grade only
			// when neither a persisted audit nor a certificate assessed the
			// service, and only when the probe actually reached it.
			if row.Grade == "-" && probe.Reachable && probe.Grade != "" {
				row.Grade = probe.Grade
				row.Evidence = "live probe " + probe.Endpoint
			}
			if probe.Reachable && len(probe.MissingHeaders) >= 3 {
				row.Status = "DEGRADED"
			}
		}
		if strings.TrimSpace(svc.Endpoint) != "" && row.Status == "UNCONFIGURED" {
			row.Status = "READY"
		}
		if (sig.DLPMatches[svc.ID] > 0) || strings.EqualFold(row.Grade, "F") {
			row.Status = "DEGRADED"
		}
		out = append(out, row)
	}
	return out
}

// AuditResult is one service's read-only audit outcome.
type AuditResult struct {
	ServiceID  string   `json:"service_id"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint,omitempty"`
	Reachable  bool     `json:"reachable"`
	HTTPStatus int      `json:"http_status,omitempty"`
	Grade      string   `json:"grade,omitempty"`
	DLPMatches int      `json:"dlp_matches"`
	DLPKinds   []string `json:"dlp_kinds,omitempty"`
	Error      string   `json:"error,omitempty"`
	// Transport and header posture, captured from the same read-only
	// response. Empty when the service was never reached.
	TLSVersion      string   `json:"tls_version,omitempty"`
	TLSCipher       string   `json:"tls_cipher,omitempty"`
	SecurityHeaders []string `json:"security_headers,omitempty"`
	MissingHeaders  []string `json:"missing_headers,omitempty"`
	ShieldHeader    string   `json:"shield_header,omitempty"`
}

// AuditSummary is the result of auditing the whole fleet.
type AuditSummary struct {
	StartedAt  string        `json:"started_at"`
	FinishedAt string        `json:"finished_at"`
	Audited    int           `json:"audited"`
	Skipped    int           `json:"skipped"`
	Results    []AuditResult `json:"results"`
}

// GradeFor derives a service grade from a DLP result: cardholder data or
// national PII is F, an exposed IBAN is C, a clean body is A.
func GradeFor(kinds []string) string {
	if len(kinds) == 0 {
		return "A"
	}
	for _, k := range kinds {
		switch bankdlp.Kind(k) {
		case bankdlp.KindPAN, bankdlp.KindPINFL, bankdlp.KindCVV, bankdlp.KindTrack:
			return "F"
		}
	}
	return "C"
}

// postureHeaders are the response headers a bank-facing service is expected
// to set. HSTS is only meaningful over TLS, so it is required only there.
var postureHeaders = []string{
	"X-Content-Type-Options",
	"Content-Security-Policy",
	"X-Frame-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// securityHeaders splits the expected headers into present and missing.
func securityHeaders(h http.Header, overTLS bool) (present, missing []string) {
	want := postureHeaders
	if overTLS {
		want = append([]string{"Strict-Transport-Security"}, want...)
	}
	for _, k := range want {
		if strings.TrimSpace(h.Get(k)) == "" {
			missing = append(missing, k)
			continue
		}
		present = append(present, k)
	}
	return present, missing
}

const (
	// maxProbeWorkers bounds one fleet pass: at most this many concurrent
	// read-only probes, whatever the registry size.
	maxProbeWorkers = 8
	// probeTimeout bounds one service probe.
	probeTimeout = 3 * time.Second
)

// ProbeAll probes every configured service concurrently and returns the
// results in registry order (unconfigured services are omitted). It is
// read-only: one bounded GET per service (HEAD when the service refuses GET),
// never a mutation, and the caller's client keeps its redirect policy.
func ProbeAll(ctx context.Context, client *http.Client, reg []Service) []AuditResult {
	if client == nil {
		client = &http.Client{Timeout: probeTimeout}
	}
	// The documented contract is that the audit never follows a redirect:
	// a 3xx from a fleet endpoint could point the probe at a spend path or a
	// different host. Keep the caller's transport and timeout, drop redirects.
	if client.CheckRedirect == nil {
		cp := *client
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &cp
	}
	var todo []Service
	for _, svc := range reg {
		if strings.TrimSpace(svc.Endpoint) != "" {
			todo = append(todo, svc)
		}
	}
	results := make([]AuditResult, len(todo))
	jobs := make(chan int)
	workers := len(todo)
	if workers > maxProbeWorkers {
		workers = maxProbeWorkers
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j] = probeOne(ctx, client, todo[j])
			}
		}()
	}
	for j := range todo {
		jobs <- j
	}
	close(jobs)
	wg.Wait()
	return results
}

// probeOne is one bounded, read-only posture probe.
func probeOne(ctx context.Context, client *http.Client, svc Service) AuditResult {
	res := AuditResult{ServiceID: svc.ID, Name: svc.Name, Endpoint: svc.Endpoint}
	reqCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, svc.Endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Sift-fleet-audit/1.0")
	resp, err := client.Do(req) // #nosec G704 -- operator-configured fleet endpoint.
	if err != nil {
		res.Error = "unreachable: " + err.Error()
		return res
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, bankdlp.MaxScanBytes))
	_ = resp.Body.Close()

	// A service that refuses GET still yields its status, TLS and header
	// posture through HEAD; the grade stays empty because no body was read.
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		head, err := http.NewRequestWithContext(reqCtx, http.MethodHead, svc.Endpoint, nil)
		if err == nil {
			head.Header.Set("User-Agent", "Sift-fleet-audit/1.0")
			if hresp, herr := client.Do(head); herr == nil { // #nosec G704 -- same endpoint.
				_ = hresp.Body.Close()
				res.Reachable = true
				res.HTTPStatus = hresp.StatusCode
				captureTransport(&res, hresp)
				res.Error = fmt.Sprintf("GET refused (%d); HEAD probe only", resp.StatusCode)
				return res
			}
		}
	}

	res.Reachable = true
	res.HTTPStatus = resp.StatusCode
	captureTransport(&res, resp)
	rep := bankdlp.Scan(body)
	res.DLPMatches = len(rep.Matches)
	for _, k := range rep.Kinds() {
		res.DLPKinds = append(res.DLPKinds, string(k))
	}
	sort.Strings(res.DLPKinds)
	// A grade is a statement about a service's answer, so only a 2xx answer
	// can produce one: an error or redirect page without PII must not read
	// as an "A" assurance.
	if res.HTTPStatus >= 200 && res.HTTPStatus < 300 {
		res.Grade = GradeFor(res.DLPKinds)
	}
	return res
}

// captureTransport records the TLS and header evidence of a response.
func captureTransport(res *AuditResult, resp *http.Response) {
	if resp.TLS != nil {
		res.TLSVersion = tls.VersionName(resp.TLS.Version)
		res.TLSCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
	}
	res.SecurityHeaders, res.MissingHeaders = securityHeaders(resp.Header, resp.TLS != nil)
	res.ShieldHeader = strings.TrimSpace(resp.Header.Get("X-Sift-Shield-Id"))
}

// Audit performs one bounded read-only probe per configured service and scans
// the bodies for cardholder and national-PII leakage.
func Audit(ctx context.Context, client *http.Client, reg []Service) AuditSummary {
	sum := AuditSummary{StartedAt: time.Now().UTC().Format(time.RFC3339)}
	sum.Results = ProbeAll(ctx, client, reg)
	// Audited counts services that actually answered; a configured but
	// unreachable service stays in Results (with its error) and is neither
	// audited nor skipped. Skipped is the unconfigured remainder.
	for _, r := range sum.Results {
		if r.Reachable {
			sum.Audited++
		}
	}
	sum.Skipped = len(reg) - len(sum.Results)
	sum.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	return sum
}
