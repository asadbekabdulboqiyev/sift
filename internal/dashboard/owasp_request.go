package dashboard

// owasp_request.go — OWASP scan request types, bounds and validation.
// Split out of owasp.go (same package, no behavior change).

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/app"
	pentestgraph "github.com/asadbekabdulboqiyev/sift/internal/pentest"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

const (
	// owaspMaxRequestBody caps the POST body.
	owaspMaxRequestBody = 32 << 10

	// owaspDefaultBudget / owaspMaxBudget bound one web scan. The web control
	// plane is deliberately tighter than the CLI: a browser request must not be
	// able to pin a server goroutine for a long time.
	owaspDefaultBudget = 400
	owaspMaxBudget     = 2000 // scanner.DefaultMaxRequests

	// owaspMaxScanSeconds caps budget/rate. It is a guard against a
	// well-formed but slow combination (budget=2000, rate=1) turning a click
	// into a five minute HTTP request.
	owaspMaxScanSeconds = 120.0

	owaspMaxRate    = 50.0
	owaspMaxTimeout = 30 // seconds
	owaspMaxPaths   = 25
)

// owaspFamilies is the set of intrusive family names the API accepts, in probe
// order. One table so the help text, the validation and the mapping to
// IntrusiveOptions cannot drift apart.
var owaspFamilies = []string{
	"crlf", "boolean-sqli", "time-sqli", "path-traversal", "ssrf", "ssti", "command-injection", "xxe", "ldap-injection", "xpath-injection", "nosql-injection", "host-header-injection", "write-methods",
}

// owaspCategoryIDs is the fixed OWASP Top 10 order the API reports in. The
// scanner's own name map is package-private, so the display name is taken from
// the report when present and falls back to the ID.
var owaspCategoryIDs = []string{
	"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10",
}

// OWASPScanRequest is the POST body for /api/owasp/scan. Unknown fields are
// rejected (DisallowUnknownFields) so a typo fails loudly instead of silently
// scanning with a default the operator did not ask for.
type OWASPScanRequest struct {
	Target    string   `json:"target"`
	Paths     []string `json:"paths,omitempty"`
	Allow     []string `json:"allow,omitempty"`
	AllowAll  bool     `json:"allowAll,omitempty"`
	Intrusive bool     `json:"intrusive,omitempty"`
	// AllowPost lets intrusive probes also carry their payloads in POST form
	// bodies (the second carrier); off by default like intrusive itself.
	AllowPost  bool     `json:"allowPost,omitempty"`
	Enable     []string `json:"enable,omitempty"`
	Passive    bool     `json:"passive,omitempty"`
	HTTP3      bool     `json:"http3,omitempty"`
	DryRun     bool     `json:"dryRun,omitempty"`
	Rate       float64  `json:"rate,omitempty"`
	Budget     int64    `json:"budget,omitempty"`
	TimeoutSec int      `json:"timeoutSec,omitempty"`
	Authorized string   `json:"authorized,omitempty"`
}

// OWASPCategoryResult is one OWASP Top 10 row as the browser sees it. Status is
// PASS, WARNING, FAIL or NOT TESTED — the last of which is not a pass.
type OWASPCategoryResult struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Findings    []string `json:"findings,omitempty"`
	Remediation []string `json:"remediation,omitempty"`
	// FindingsDetail carries confidence and evidence for each finding so IT
	// specialists can audit claims and false positives can be downgraded
	// (e.g. Heuristic on static/non-auth targets) instead of presented as
	// confirmed vulnerabilities.
	FindingsDetail []OWASPFinding `json:"findings_detail,omitempty"`
}

// OWASPFinding is a passive or intrusive finding. Confidence is lifted out of
// the Evidence prefix (scanner.Vulnerability has no Confidence field).
type OWASPFinding struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Title      string `json:"title"`
	Parameter  string `json:"parameter,omitempty"`
	CWE        string `json:"cwe,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	// Request / Response are the raw repro request/response (if any), so IT
	// specialists can verify the finding manually instead of trusting the
	// scanner output blindly.
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
}

// OWASPScanResult is the /api/owasp/scan response.
type OWASPScanResult struct {
	OK         bool                  `json:"ok"`
	Target     string                `json:"target"`
	Scope      []string              `json:"scope"`
	DryRun     bool                  `json:"dryRun"`
	Intrusive  bool                  `json:"intrusive"`
	Passive    bool                  `json:"passive"`
	Tested     int                   `json:"tested"`
	Total      int                   `json:"total"`
	Score      int                   `json:"score"`
	Grade      string                `json:"grade"`
	Categories []OWASPCategoryResult `json:"categories"`
	Findings   []OWASPFinding        `json:"findings,omitempty"`
	// AttackSurface groups the findings into entry -> weakness -> vector ->
	// impact paths with a sanitized Safe PoC each. Built server-side so raw
	// captured requests never leave the process unredacted.
	AttackSurface *pentestgraph.Graph `json:"attack_surface,omitempty"`
	Gate          scanner.GuardStats  `json:"gate"`
	Notes         []string            `json:"notes,omitempty"`
}

// owaspDeny is the 403 body. `denied` distinguishes an authorization refusal
// from a malformed request, so the UI can show the reason instead of a
// generic failure.
type owaspDeny struct {
	OK     bool   `json:"ok"`
	Denied bool   `json:"denied"`
	Reason string `json:"reason"`
}

// owaspScopeHost renders a parsed target as a Guard scope pattern: a bare host
// matches the host on any port, and an IPv6 literal is bracketed so the
// pattern parser can tell the host from the port.
func owaspScopeHost(u *url.URL) string {
	host := u.Hostname()
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// owaspFamilyOptions maps validated family names onto scanner options.
// `intrusive` with no family list means every family.
func owaspFamilyOptions(intrusive bool, families []string) (scanner.IntrusiveOptions, error) {
	if intrusive && len(families) == 0 {
		return scanner.IntrusiveOptions{
			CRLFInjection:     true,
			BooleanSQLi:       true,
			TimeBasedSQLi:     true,
			PathTraversal:     true,
			SSRFIndicators:    true,
			SSTI:              true,
			CommandInjection:  true,
			XXE:               true,
			LDAPInjection:     true,
			XPathInjection:    true,
			NoSQLInjection:    true,
			HostHeader:        true,
			WriteMethodProbes: true,
		}, nil
	}
	var o scanner.IntrusiveOptions
	for _, name := range families {
		known := false
		for _, valid := range owaspFamilies {
			if name == valid {
				known = true
				break
			}
		}
		if !known {
			return scanner.IntrusiveOptions{}, fmt.Errorf(
				"unknown probe family %q (valid: %s)", name, strings.Join(owaspFamilies, ", "))
		}
		switch name {
		case "crlf":
			o.CRLFInjection = true
		case "boolean-sqli":
			o.BooleanSQLi = true
		case "time-sqli":
			o.TimeBasedSQLi = true
		case "path-traversal":
			o.PathTraversal = true
		case "ssrf":
			o.SSRFIndicators = true
		case "ssti":
			o.SSTI = true
		case "command-injection":
			o.CommandInjection = true
		case "xxe":
			o.XXE = true
		case "ldap-injection":
			o.LDAPInjection = true
		case "xpath-injection":
			o.XPathInjection = true
		case "nosql-injection":
			o.NoSQLInjection = true
		case "host-header-injection":
			o.HostHeader = true
		case "write-methods":
			o.WriteMethodProbes = true
		}
	}
	return o, nil
}

// owaspValidateTarget normalizes and structurally validates the target. Only
// http(s) URLs with a host and without userinfo are accepted — the same
// structural refusals the Guard applies, checked early so the operator gets a
// clear message instead of a refused probe.
func owaspValidateTarget(raw string) (*url.URL, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target must use http:// or https://, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("target has no host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("target must not embed credentials")
	}
	u.Fragment = ""
	return u, nil
}

// owaspValidatePaths checks the extra base paths: root-relative, no scheme or
// host of their own, bounded in number.
func owaspValidatePaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > owaspMaxPaths {
		return nil, fmt.Errorf("at most %d paths, got %d", owaspMaxPaths, len(paths))
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("path %q must start with /", p)
		}
		if strings.Contains(p, "://") {
			return nil, fmt.Errorf("path %q must not include a scheme or host", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// owaspValidateFlags bounds every numeric knob the browser can send. Zero means
// "use the default"; anything out of range is a usage error, not something to
// silently clamp — the operator should know what will actually be enforced.
func owaspValidateFlags(req *OWASPScanRequest) (rps float64, budget int64, timeout time.Duration, err error) {
	return app.ValidateScanFlags(req.Rate, req.Budget, req.TimeoutSec, app.ScanFlagLimits{
		DefaultRate:    scanner.DefaultRPS,
		MaxRate:        owaspMaxRate,
		DefaultBudget:  owaspDefaultBudget,
		MaxBudget:      owaspMaxBudget,
		MaxTimeoutSec:  owaspMaxTimeout,
		MaxScanSeconds: owaspMaxScanSeconds,
	})
}
