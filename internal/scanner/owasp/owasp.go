package owasp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	proreport "github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// TLSVerifyWarning is the exact warning surfaced in reports when certificate
// verification has been explicitly disabled for an authorized lab.
const TLSVerifyWarning = "TLS verify OFF - authorized lab mode"

// Options configures TLS behaviour inside the OWASP checker. Use
// DefaultOptions for the secure-by-default configuration.
type Options struct {
	// TLSVerify enables x509 certificate chain and hostname verification.
	// It is ON by default. Disabling it is an explicit, authorized lab opt-out.
	TLSVerify bool
}

// DefaultOptions returns the secure-by-default OWASP TLS configuration.
func DefaultOptions() Options {
	return Options{TLSVerify: true}
}

// Default is the configuration used by the legacy NewOWASPChecker entry point.
// Only set TLSVerify=false in an authorized lab where self-signed certificates
// must be accepted.
var Default = DefaultOptions()

// TLSVerifyEnabled reports the process-wide default. It is deliberately a pure
// read of Default: a per-checker opt-out lives on that checker and its report,
// so it cannot leak into another scan or report.
func TLSVerifyEnabled() bool {
	return Default.TLSVerify
}

// OWASPChecker performs automated OWASP Top 10 checks
//
//nolint:revive // reason: renaming exported identifier would break the public API
type OWASPChecker struct {
	Target    string
	Client    *http.Client
	Results   *OWASPReport
	Transport *http.Transport

	// InsecureTLS is true only for a checker built with an explicit opt-out.
	// It is copied to the report so Render() warns about this scan alone.
	InsecureTLS bool

	// OnCategory, when non-nil, is called with each category ID as its
	// checks complete during CheckAll. Live UIs use it for progress (the
	// full CheckAll otherwise runs silent for its entire duration). It
	// must be cheap and must not block: categories run sequentially on
	// the caller's goroutine.
	OnCategory func(id string)

	// Requester, when set, is the safety gate every probe goes through. This
	// is the difference between a sanctioned assessment and an attack: it
	// enforces the scope allowlist, the intrusive opt-in, the request budget,
	// the per-host rate limit, the timeout, the response size cap and the
	// dry-run mode. Production callers (scan/pentest) always set it; without
	// it the checker falls back to its own unrestricted client, which is
	// test-only behaviour.
	Requester core.Requester

	// DialControl, when set, is installed on the dialers this checker uses
	// outside the Requester path — today the deprecated-TLS probe, which has
	// to open its own connection to offer an old protocol version. It runs
	// with the peer address already resolved, so the authorization decision
	// still applies to the address actually dialed. Nil leaves those dials
	// unchanged.
	DialControl func(network, address string, c syscall.RawConn) error

	// intrusiveNow marks the category currently running as intrusive. Set by
	// runIntrusive only; controls whether makeRequest reports the probe as
	// intrusive to the gate.
	intrusiveNow bool

	// probeCat is the category currently running (set by newCategory) and
	// probesOK counts, per category, the probes that actually reached the
	// server. A category with a zero count produced no evidence — because the
	// gate refused it, dry-run was on, or the connection failed — and must be
	// reported as NOT TESTED rather than PASS. Coverage, not confidence.
	probeCat string
	probesOK map[string]int
}

// ProbeCoverage reports how many probes of each OWASP category actually got a
// response from the server. Categories absent from the map were never entered.
func (c *OWASPChecker) ProbeCoverage() map[string]int {
	out := make(map[string]int, len(c.probesOK))
	for k, v := range c.probesOK {
		out[k] = v
	}
	return out
}

// noteProbe records that the current category got a real response.
func (c *OWASPChecker) noteProbe() {
	if c.probeCat == "" {
		return
	}
	if c.probesOK == nil {
		c.probesOK = make(map[string]int, 10)
	}
	c.probesOK[c.probeCat]++
}

// OWASPReport contains results for all 10 categories
//
//nolint:revive // reason: renaming exported identifier would break the public API
type OWASPReport struct {
	Categories map[string]*OWASPCategory
	Score      int    // 0-100 (100 = fully compliant)
	Grade      string // A-F

	// InsecureTLS is copied from the checker that produced this report. Zero
	// means verification was ON; reports use it to emit the lab-mode warning.
	InsecureTLS bool
}

// OWASPCategory represents one OWASP category
//
//nolint:revive // reason: renaming exported identifier would break the public API
type OWASPCategory struct {
	ID          string
	Name        string
	Status      string // PASS, WARNING, FAIL
	Score       int    // 0-100
	Findings    []string
	Remediation []string
	// FindingsConfidence is aligned by index with Findings. Values: High,
	// Medium, Low, Heuristic. Empty means unscored.
	FindingsConfidence []string
	// FindingsEvidence is aligned by index with Findings. Short repro or
	// signal text so an IT specialist can verify the claim manually.
	FindingsEvidence []string
	// FindingsRequest is aligned by index with Findings. Raw request sent
	// for repro (if any).
	FindingsRequest []string
	// FindingsResponse is aligned by index with Findings. Raw response
	// observed for repro (if any).
	FindingsResponse []string
}

var owaspCategories = map[string]string{
	"A01": "Broken Access Control",
	"A02": "Cryptographic Failures",
	"A03": "Injection",
	"A04": "Insecure Design",
	"A05": "Security Misconfiguration",
	"A06": "Vulnerable and Outdated Components",
	"A07": "Identification and Authentication Failures",
	"A08": "Software and Data Integrity Failures",
	"A09": "Security Logging and Monitoring Failures",
	"A10": "Server-Side Request Forgery (SSRF)",
}

// NewOWASPChecker creates a new OWASP checker for the given target using
// Default, which verifies TLS certificates by default. Authorization of the
// target is still required before any probe is sent.
func NewOWASPChecker(target string) *OWASPChecker {
	return NewOWASPCheckerWithOptions(target, Default)
}

// NewOWASPCheckerWithOptions creates a checker with an explicit TLS
// configuration. It is the single implementation; NewOWASPChecker only
// supplies Default.
func NewOWASPCheckerWithOptions(target string, opts Options) *OWASPChecker {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !opts.TLSVerify, // #nosec G402 -- only when explicitly disabled for an authorized lab
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}

	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &OWASPChecker{
		Target:      target,
		Client:      client,
		Transport:   transport,
		InsecureTLS: !opts.TLSVerify,
	}
}

// CheckAll runs all OWASP Top 10 checks and returns the report
func (c *OWASPChecker) CheckAll() *OWASPReport {
	report := &OWASPReport{
		Categories:  make(map[string]*OWASPCategory),
		InsecureTLS: c.InsecureTLS,
	}

	// Categories run sequentially on the shared checker. Concurrency was
	// tried and reverted: with several categories probing at once through
	// one rate limiter, burst demand starved individual probes (refused or
	// dropped connections), silently costing findings — A02's cookie check
	// and A04's rate-limit probe depend on every one of their requests
	// actually reaching the server. Deterministic evidence beats latency
	// here; the rate limiter (pentest default 50/s) bounds the phase to a
	// few seconds against responsive targets, and OnCategory keeps the
	// phase visibly progressing. A03/A05/A07/A10 send payloads that can
	// trigger server-side effects: their runs set intrusiveNow, exactly
	// as runIntrusive did before. With the gate closed they come back
	// with no evidence instead of probing.
	type categoryRun struct {
		id        string
		intrusive bool
		check     func(*OWASPChecker) *OWASPCategory
	}
	runs := []categoryRun{
		{"A01", false, (*OWASPChecker).checkA01},
		{"A02", false, (*OWASPChecker).checkA02},
		{"A03", true, (*OWASPChecker).checkA03},
		{"A04", false, (*OWASPChecker).checkA04},
		{"A05", true, (*OWASPChecker).checkA05},
		{"A06", false, (*OWASPChecker).checkA06},
		{"A07", true, (*OWASPChecker).checkA07},
		{"A08", false, (*OWASPChecker).checkA08},
		{"A09", false, (*OWASPChecker).checkA09},
		{"A10", true, (*OWASPChecker).checkA10},
	}
	if c.probesOK == nil {
		c.probesOK = make(map[string]int, len(runs))
	}
	for _, run := range runs {
		c.intrusiveNow = run.intrusive
		report.Categories[run.id] = run.check(c)
		c.intrusiveNow = false
		c.onCategoryDone(run.id)
	}

	// A category with zero probe coverage produced no evidence: the gate
	// refused every probe, the scan was a dry run, or the server was never
	// reached. Reporting it as PASS would be claiming something we did not
	// test. Mark it NOT TESTED and discard any conclusion drawn without
	// responses so the report cannot overstate coverage or emit false
	// positives from unreachable/WAF-blocked targets.
	for id, cat := range report.Categories {
		if cat == nil {
			continue
		}
		if c.probesOK == nil || c.probesOK[id] == 0 {
			cat.Status = "NOT TESTED"
			cat.Score = 0
			cat.Findings = nil
			cat.Remediation = nil
		}
	}

	report.Score = c.CalculateScore(report)
	report.Grade = c.calculateGrade(report.Score)
	testedCount := 0
	for _, cat := range report.Categories {
		if cat != nil && cat.Status != "NOT TESTED" {
			testedCount++
		}
	}
	if testedCount == 0 {
		report.Grade = ""
	}

	c.Results = report
	return report
}

// onCategoryDone reports one finished category to the optional progress hook.
func (c *OWASPChecker) onCategoryDone(id string) {
	if c.OnCategory != nil {
		c.OnCategory(id)
	}
}

func (c *OWASPChecker) newCategory(id string) *OWASPCategory {
	// Attribution point: every check calls newCategory before it probes, so
	// makeRequest can credit responses to the category that sent them.
	c.probeCat = id
	if c.probesOK == nil {
		c.probesOK = make(map[string]int, 10)
	}
	if _, seen := c.probesOK[id]; !seen {
		c.probesOK[id] = 0
	}
	return &OWASPCategory{
		ID:          id,
		Name:        owaspCategories[id],
		Status:      "PASS",
		Score:       100,
		Findings:    make([]string, 0),
		Remediation: make([]string, 0),
	}
}

func (c *OWASPChecker) addFinding(cat *OWASPCategory, finding, remediation, severity string) {
	c.addFindingWithConfidence(cat, finding, remediation, severity, "", "", "", "")
}

// addFindingWithConfidence is like addFinding but records a confidence level
// (High/Medium/Low/Heuristic), short evidence text, and optional request/
// response repro so results are auditable and false positives on
// static/non-auth targets can be downgraded instead of presented as confirmed
// findings.
func (c *OWASPChecker) addFindingWithConfidence(cat *OWASPCategory, finding, remediation, severity, confidence, evidence, request, response string) {
	cat.Findings = append(cat.Findings, fmt.Sprintf("[%s] %s", strings.ToUpper(severity), finding))
	cat.Remediation = append(cat.Remediation, remediation)
	cat.FindingsConfidence = append(cat.FindingsConfidence, confidence)
	cat.FindingsEvidence = append(cat.FindingsEvidence, evidence)
	cat.FindingsRequest = append(cat.FindingsRequest, request)
	cat.FindingsResponse = append(cat.FindingsResponse, response)

	switch severity {
	case "critical":
		cat.Score -= 30
	case "high":
		cat.Score -= 20
	case "medium":
		cat.Score -= 10
	case "low":
		cat.Score -= 5
	}

	if cat.Score < 0 {
		cat.Score = 0
	}

	switch {
	case cat.Score <= 30:
		cat.Status = "FAIL"
	case cat.Score <= 70:
		cat.Status = "WARNING"
	default:
		cat.Status = "PASS"
	}
}

func (c *OWASPChecker) makeRequest(method, path string, headers http.Header, body io.Reader) (*http.Response, string) {
	return c.makeRequestURL(method, c.Target, path, headers, body)
}

// makeRequestURL is makeRequest against an explicit base URL, for the one
// check that has to speak a different scheme than the target: A02's
// HTTP-to-HTTPS enforcement test.
//
// Every probe must go through this function. A request built anywhere else
// skips the Requester entirely — and with it the scope pattern, the rate
// limiter, the request budget, the dry-run switch and the intrusive gate, all
// at once. A02's HTTPS probe used to build its own http.Client and did exactly
// that: one unscoped, un-rate-limited request per scan that dry-run could not
// prevent.
func (c *OWASPChecker) makeRequestURL(method, baseURL, path string, headers http.Header, body io.Reader) (*http.Response, string) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, ""
	}

	if idx := strings.Index(path, "?"); idx != -1 {
		u.Path = path[:idx]
		u.RawQuery = path[idx+1:]
	} else {
		u.Path = path
	}

	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		return nil, ""
	}

	req.Header.Set("User-Agent", "Sift-owasp/1.0")
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}

	// Route through the safety gate when one is installed. A refusal returns
	// (nil, ""), which every caller already treats as "no evidence", so a
	// probe the policy forbids simply produces no finding rather than an
	// error or, worse, a request that was actually sent.
	if c.Requester != nil {
		raw := u.String()
		if err := c.Requester.Check(context.Background(), method, raw, c.intrusiveNow); err != nil {
			return nil, ""
		}
		resp, err := c.Requester.Do(req)
		if err != nil {
			return nil, ""
		}
		respBody, _ := core.ReadBody(resp, core.DefaultProbeLimit)
		c.noteProbe()
		return resp, string(respBody)
	}

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, ""
	}

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	_ = resp.Body.Close()
	c.noteProbe()

	return resp, string(respBody)
}

// --- Score & Grade Calculation ---

// CalculateScore calculates the overall score from all categories.
//
// Categories explicitly marked NOT TESTED carry no evidence and are excluded:
// counting them as 100 would let an untested (or gate-refused) scan report a
// perfect score. If nothing was tested, the score is 0.
func (c *OWASPChecker) CalculateScore(report *OWASPReport) int {
	if len(report.Categories) == 0 {
		return 0
	}

	totalScore, tested := 0, 0
	for _, cat := range report.Categories {
		if cat == nil || cat.Status == "NOT TESTED" {
			continue
		}
		totalScore += cat.Score
		tested++
	}
	if tested == 0 {
		return 0
	}

	return totalScore / tested
}

// calculateGrade is a thin wrapper over the shared ladder. A local copy used
// to give 69 a D where the CLI gave it a C; delegating makes that drift
// impossible. The receiver is kept so existing call sites do not change.
func (c *OWASPChecker) calculateGrade(score int) string {
	return proreport.GradeForScore(score)
}

// Render produces a formatted text report
func (c *OWASPChecker) Render() string {
	if c.Results == nil {
		return "No results available. Run CheckAll() first."
	}

	r := c.Results
	var b strings.Builder

	b.WriteString("\n╔══════════════════════════════════════════════════════════════╗\n")
	b.WriteString("║           OWASP TOP 10 — AUTOMATED SECURITY AUDIT          ║\n")
	b.WriteString("╠══════════════════════════════════════════════════════════════╣\n")
	gradeDisplay := r.Grade
	if gradeDisplay == "" {
		gradeDisplay = "N/A"
	}
	_, _ = fmt.Fprintf(&b, "║  Target: %-50s ║\n", r.Categories["A01"].Name)
	_, _ = fmt.Fprintf(&b, "║  Score:  %d/100  Grade: %-35s ║\n", r.Score, gradeDisplay)
	b.WriteString("╚══════════════════════════════════════════════════════════════╝\n\n")

	// Category order
	order := []string{"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"}

	for _, id := range order {
		cat := r.Categories[id]
		if cat == nil {
			continue
		}

		statusIcon := "✅"
		switch cat.Status {
		case "FAIL":
			statusIcon = "❌"
		case "WARNING":
			statusIcon = "⚠️"
		case "NOT TESTED":
			statusIcon = "➖"
		}

		_, _ = fmt.Fprintf(&b, "┌─── %s: %s ─── %s [%d/100]\n", cat.ID, cat.Name, statusIcon, cat.Score)

		if len(cat.Findings) == 0 {
			b.WriteString("│  No findings\n")
		} else {
			for i, f := range cat.Findings {
				_, _ = fmt.Fprintf(&b, "│  %s\n", f)
				if i < len(cat.Remediation) {
					_, _ = fmt.Fprintf(&b, "│    → %s\n", cat.Remediation[i])
				}
			}
		}
		b.WriteString("└──────────────────────────────────────────────\n\n")
	}

	// Summary
	passCount, warnCount, failCount, notTestedCount := 0, 0, 0, 0
	for _, cat := range r.Categories {
		switch cat.Status {
		case "PASS":
			passCount++
		case "WARNING":
			warnCount++
		case "FAIL":
			failCount++
		case "NOT TESTED":
			notTestedCount++
		}
	}

	b.WriteString("════════════════════════════════════════════════════════════════\n")
	if notTestedCount > 0 {
		_, _ = fmt.Fprintf(&b, " SUMMARY: ✅ %d PASS  ⚠️  %d WARNING  ❌ %d FAIL  ➖ %d NOT TESTED\n", passCount, warnCount, failCount, notTestedCount)
	} else {
		_, _ = fmt.Fprintf(&b, " SUMMARY: ✅ %d PASS  ⚠️  %d WARNING  ❌ %d FAIL\n", passCount, warnCount, failCount)
	}
	_, _ = fmt.Fprintf(&b, " OVERALL SCORE: %d/100  GRADE: %s\n", r.Score, gradeDisplay)
	// Warn only for this checker's own opt-out, never for a global setting.
	if c.Results.InsecureTLS || c.InsecureTLS {
		b.WriteString(" " + TLSVerifyWarning + "\n")
	}
	b.WriteString("════════════════════════════════════════════════════════════════\n")

	return b.String()
}

// --- Helpers ---

func (c *OWASPChecker) extractHost() string {
	u, err := url.Parse(c.Target)
	if err != nil {
		host := c.Target
		if idx := strings.Index(host, ":"); idx != -1 {
			host = host[:idx]
		}
		return host
	}
	return u.Hostname()
}

func (c *OWASPChecker) extractPort() int {
	u, err := url.Parse(c.Target)
	if err != nil {
		return 80
	}
	portStr := u.Port()
	if portStr == "" {
		if u.Scheme == "https" {
			return 443
		}
		return 80
	}
	port, _ := strconv.Atoi(portStr)
	return port
}

// isLoopbackHost is deliberately broader than shared.IsLoopbackHost: OWASP
// targets may use "foo.localhost" (a wildcard-DNS spelling) and mixed case,
// both of which must be treated as local. Do not replace this with the shared
// helper without preserving the ".localhost" suffix check.
func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
