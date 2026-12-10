package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// CVEDetector fingerprints a target and accumulates matched CVE findings.
type CVEDetector struct {
	Target string
	Client *http.Client
	// DialControl is the same dial-time authorization hook the Guard installs
	// on HTTP probes. The fingerprint GET is a raw connect, so without it the
	// CVE stage can reach an address the Gate never approved.
	DialControl func(network, address string, c syscall.RawConn) error
	Results     *CVEReport
}

// CVEReport holds the outcome of a single CVE detection run.
type CVEReport struct {
	Target   string     `json:"target"`
	ScanTime time.Time  `json:"scan_time"`
	CVEs     []CVEMatch `json:"cves"`
	// RiskScore is the CVE BURDEN: it starts at 0 and grows with every matched
	// CVE, capped at 100. Higher is WORSE. It is deliberately serialized as
	// cve_risk_score, never risk_score: core.ScanResult.RiskScore starts at 100
	// and is deducted from, so higher is BETTER there. Sharing one JSON key made
	// the same number mean opposite things depending on the endpoint.
	// The Go identifier stays RiskScore so existing cmd/ callers keep building;
	// only the wire name changes. See SeverityGrade for the matching scale.
	RiskScore int    `json:"cve_risk_score"`
	Grade     string `json:"grade"` // SeverityGrade scale, not report.GradeForScore
}

// CVEMatch describes one CVE matched against the scanned target.
type CVEMatch struct {
	CVEID       string     `json:"cve_id"`
	Description string     `json:"description"`
	Severity    string     `json:"severity"`
	CVSS        float64    `json:"cvss"`
	CWE         string     `json:"cwe"`
	Product     string     `json:"product"`
	Version     string     `json:"version"`
	FixedIn     string     `json:"fixed_in"`
	Evidence    string     `json:"evidence,omitempty"`
	Impact      string     `json:"impact"`
	Remediation string     `json:"remediation"`
	PoC         ExploitPoC `json:"poc,omitempty"`
	References  []string   `json:"references,omitempty"`
	Source      string     `json:"source,omitempty"` // "signature" | "nvd"
}

// CVEFinding is an alias for CVEMatch (used in tests)
type CVEFinding = CVEMatch

// ExploitPoC describes a proof-of-concept for a matched CVE.
type ExploitPoC struct {
	Type        string   `json:"type,omitempty"`
	Description string   `json:"description,omitempty"`
	Steps       []string `json:"steps,omitempty"`
	Request     string   `json:"request,omitempty"`
	Script      string   `json:"script,omitempty"`
	Conditions  string   `json:"conditions,omitempty"`
}

type cveSignature struct {
	CVEID       string
	Description string
	Severity    string
	CVSS        float64
	CWE         string
	Product     string
	Version     string
	FixedIn     string
	Impact      string
	Remediation string
	References  []string
	Patterns    []cvePattern
	PoCTemplate ExploitPoC
}

type cvePattern struct {
	Type    string
	Match   string
	Negate  bool
	Version string
	VerNum  string
}

// NewCVEDetector creates a CVE detector for the given target. Standalone
// callers (and tests) get an uncontrolled client; inside a pentest use
// NewCVEDetectorWithControl so the fingerprint probe carries the Gate's
// dial-time decision.
func NewCVEDetector(target string) *CVEDetector {
	return NewCVEDetectorWithControl(target, nil)
}

// NewCVEDetectorWithControl creates a CVE detector whose probe client checks
// every resolved peer with control before connecting.
func NewCVEDetectorWithControl(target string, control func(network, address string, c syscall.RawConn) error) *CVEDetector {
	return &CVEDetector{
		Target:      target,
		DialControl: control,
		Client:      core.NewHTTPClientWithControl(core.DefaultFingerprint, 10*time.Second, false, control),
		Results: &CVEReport{
			Target: target,
			CVEs:   make([]CVEMatch, 0),
		},
	}
}

// Scan fingerprints the target, matches known CVEs and returns the report.
func (d *CVEDetector) Scan() *CVEReport {
	d.Results.ScanTime = time.Now()
	tech := d.fingerprint()
	for _, sig := range cveDatabase {
		match := d.checkCVE(sig, tech)
		if match != nil {
			match.PoC = d.generatePoC(match)
			d.Results.CVEs = append(d.Results.CVEs, *match)
		}
	}
	d.Results.RiskScore = d.calculateRisk()
	d.Results.Grade = SeverityGrade(d.Results.RiskScore)
	sort.Slice(d.Results.CVEs, func(i, j int) bool {
		so := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
		return so[d.Results.CVEs[i].Severity] < so[d.Results.CVEs[j].Severity]
	})
	return d.Results
}

func (d *CVEDetector) fingerprint() map[string]string {
	tech := make(map[string]string)
	// Use d.Client, not a fresh probe client: callers swap in an authenticated,
	// dial-controlled client and the fingerprint request must honour the same
	// cookies, timeout and Gate decision as the rest of the CVE stage.
	resp, err := core.SendProbeWithClient(d.Target, "GET", "/", nil, d.Client)
	if err != nil {
		return tech
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	bodyStr := string(body)
	server := resp.Header.Get("Server")
	poweredBy := resp.Header.Get("X-Powered-By")
	tech["server"] = server
	tech["powered_by"] = poweredBy
	tech["body"] = bodyStr
	if server != "" {
		for _, pat := range []struct{ re, key string }{
			{`(?i)Apache/(\d+\.\d+\.\d+)`, "apache_version"},
			{`(?i)nginx/(\d+\.\d+\.\d+)`, "nginx_version"},
			{`(?i)Microsoft-IIS/(\d+\.\d+)`, "iis_version"},
			{`(?i)Apache-Coyote/(\d+\.\d+)`, "tomcat_version"},
		} {
			re := regexp.MustCompile(pat.re)
			if m := re.FindStringSubmatch(server); len(m) > 1 {
				tech[pat.key] = m[1]
			}
		}
	}
	if poweredBy != "" {
		l := strings.ToLower(poweredBy)
		if strings.Contains(l, "php") {
			tech["php"] = "true"
			re := regexp.MustCompile(`PHP/(\d+\.\d+\.\d+)`)
			if m := re.FindStringSubmatch(poweredBy); len(m) > 1 {
				tech["php_version"] = m[1]
			}
		}
		if strings.Contains(l, "asp.net") {
			tech["aspnet"] = "true"
		}
		if strings.Contains(l, "spring") {
			tech["spring"] = "true"
		}
		if strings.Contains(l, "spring") || strings.Contains(l, "tomcat") || strings.Contains(l, "java") ||
			strings.Contains(l, "jboss") || strings.Contains(l, "glassfish") || strings.Contains(l, "wildfly") ||
			strings.Contains(l, "weblogic") {
			tech["java"] = "true"
		}
	}
	serverLower := strings.ToLower(server)
	if strings.Contains(serverLower, "coyote") || strings.Contains(serverLower, "tomcat") {
		tech["tomcat"] = "true"
		tech["java"] = "true"
	}
	for _, cookie := range resp.Cookies() {
		name := strings.ToLower(cookie.Name)
		switch {
		case strings.Contains(name, "phpsessid"):
			tech["php"] = "true"
		case strings.Contains(name, "jsessionid"):
			tech["java"] = "true"
		case strings.Contains(name, "wordpress_"):
			tech["wordpress"] = "true"
		case strings.Contains(name, "bigipserver"):
			tech["bigip"] = "true"
		}
	}
	for _, sc := range resp.Header.Values("Set-Cookie") {
		l := strings.ToLower(sc)
		if strings.Contains(l, "jsessionid") {
			tech["java"] = "true"
		}
		if strings.Contains(l, "phpsessid") {
			tech["php"] = "true"
		}
		if strings.Contains(l, "wordpress_logged_in") {
			tech["wordpress"] = "true"
		}
		if strings.Contains(l, "bigipserver") {
			tech["bigip"] = "true"
		}
		if strings.Contains(l, "shirosession") || strings.Contains(l, "rememberme") {
			tech["shiro"] = "true"
		}
	}
	bodyLower := strings.ToLower(bodyStr)
	if strings.Contains(bodyLower, "whitelabel error page") {
		tech["spring"] = "true"
		tech["java"] = "true"
	}
	if strings.Contains(bodyStr, "Drupal") || strings.Contains(bodyStr, "drupal") {
		tech["drupal"] = "true"
	}
	if strings.Contains(bodyStr, "Joomla") || strings.Contains(bodyStr, "joomla") {
		tech["joomla"] = "true"
	}
	if strings.Contains(bodyStr, "GitLab") || strings.Contains(bodyStr, "X-Gitlab") {
		tech["gitlab"] = "true"
	}
	if strings.Contains(bodyStr, "BIG-IP") {
		tech["bigip"] = "true"
	}
	if strings.Contains(bodyLower, "jenkins") {
		tech["jenkins"] = "true"
	}
	if strings.Contains(bodyLower, "struts") {
		tech["struts"] = "true"
	}
	if strings.Contains(bodyLower, "wp-content") {
		tech["wordpress"] = "true"
	}
	metaRe := regexp.MustCompile(`(?i)<meta[^>]*content=\"([^\"]*)\"[^>]*name=\"generator\"[^>]*>`)
	if m := metaRe.FindStringSubmatch(bodyStr); len(m) > 1 {
		g := strings.ToLower(m[1])
		if strings.Contains(g, "drupal") {
			tech["drupal"] = "true"
		}
		if strings.Contains(g, "wordpress") {
			tech["wordpress"] = "true"
		}
		if strings.Contains(g, "joomla") {
			tech["joomla"] = "true"
		}
	}
	metaRe2 := regexp.MustCompile(`(?i)<meta[^>]*name=\"generator\"[^>]*content=\"([^\"]*)\"[^>]*>`)
	if m := metaRe2.FindStringSubmatch(bodyStr); len(m) > 1 {
		g := strings.ToLower(m[1])
		if strings.Contains(g, "drupal") {
			tech["drupal"] = "true"
		}
		if strings.Contains(g, "wordpress") {
			tech["wordpress"] = "true"
		}
		if strings.Contains(g, "joomla") {
			tech["joomla"] = "true"
		}
	}
	tech["proto"] = resp.Proto
	if strings.Contains(resp.Proto, "2") {
		tech["http2"] = "true"
	}
	for key, values := range resp.Header {
		if len(values) == 0 {
			continue
		}
		lk := strings.ToLower(key)
		if strings.Contains(lk, "x-gitlab") {
			tech["gitlab"] = "true"
		}
		if strings.Contains(lk, "x-owa-version") {
			tech["exchange"] = "true"
		}
	}
	return tech
}

var (
	cvePatternOnce    sync.Once
	cvePatternCacheMu sync.RWMutex
	cvePatternCache   = make(map[string]*regexp.Regexp)
	cvePatternInvalid = make(map[string]struct{})
)

// compileCVEPattern returns a shared compiled regex for expr. Invalid
// expressions return nil and are cached as invalid so malformed signatures are
// skipped without repeated compilation, matching the previous checkCVE behavior.
func compileCVEPattern(expr string) *regexp.Regexp {
	cvePatternCacheMu.RLock()
	re := cvePatternCache[expr]
	_, invalid := cvePatternInvalid[expr]
	cvePatternCacheMu.RUnlock()
	if re != nil || invalid {
		return re
	}

	compiled, err := regexp.Compile(expr)
	cvePatternCacheMu.Lock()
	defer cvePatternCacheMu.Unlock()
	if err != nil {
		cvePatternInvalid[expr] = struct{}{}
		return nil
	}
	cvePatternCache[expr] = compiled
	return compiled
}

// initCVEPatternCache precompiles every database pattern once. Custom
// signatures that are not in cveDatabase are still compiled on first use.
func initCVEPatternCache() {
	cvePatternOnce.Do(func() {
		for _, sig := range cveDatabase {
			for _, pat := range sig.Patterns {
				compileCVEPattern(pat.Match)
			}
		}
	})
}

func (d *CVEDetector) checkCVE(sig cveSignature, tech map[string]string) *CVEMatch {
	initCVEPatternCache()
	matched := false
	evidence := make([]string, 0)
	for _, pat := range sig.Patterns {
		re := compileCVEPattern(pat.Match)
		if re == nil {
			continue
		}
		var value string
		switch pat.Type {
		case "header":
			value = tech["server"] + " " + tech["powered_by"]
		case "body":
			value = tech["body"]
		case "server":
			value = tech["server"]
		case "path":
			for key, val := range tech {
				if strings.HasSuffix(key, "_path") && val == "true" {
					matched = true
					evidence = append(evidence, fmt.Sprintf("path:%s", key))
					break
				}
			}
			if matched {
				continue
			}
			value = tech["server"] + " " + tech["body"]
		case "cookie":
			for key, val := range tech {
				if (key == "wordpress" || key == "java" || key == "bigip" || key == "django") && val == "true" {
					matched = true
					evidence = append(evidence, fmt.Sprintf("cookie:%s", key))
				}
			}
			if matched {
				continue
			}
			continue
		case "meta":
			value = tech["body"]
		default:
			value = tech["server"] + " " + tech["body"] + " " + tech["powered_by"]
		}
		if re.MatchString(value) {
			matched = true
			evidence = append(evidence, fmt.Sprintf("%s:%s", pat.Type, pat.Match))
		}
	}
	if !matched {
		return nil
	}
	version := sig.Version
	if v, ok := tech["apache_version"]; ok && strings.Contains(strings.ToLower(sig.Product), "apache") {
		version = v
	}
	return &CVEMatch{
		CVEID: sig.CVEID, Description: sig.Description, Severity: sig.Severity,
		CVSS: sig.CVSS, CWE: sig.CWE, Product: sig.Product, Version: version,
		FixedIn: sig.FixedIn, Evidence: strings.Join(evidence, "; "),
		Impact: sig.Impact, Remediation: sig.Remediation, References: sig.References,
	}
}

func (d *CVEDetector) generatePoC(match *CVEMatch) ExploitPoC {
	for _, sig := range cveDatabase {
		if sig.CVEID == match.CVEID {
			poc := sig.PoCTemplate
			poc.Request = strings.ReplaceAll(poc.Request, "TARGET", d.Target)
			poc.Script = strings.ReplaceAll(poc.Script, "TARGET", d.Target)
			poc.Script = strings.ReplaceAll(poc.Script, "TARGET_HOST", d.Target)
			return poc
		}
	}
	return ExploitPoC{Type: "manual", Description: "No automated PoC available", Conditions: "Manual verification required"}
}

// calculateRisk accumulates CVE weight from zero: higher means a heavier known
// CVE burden, i.e. worse. This is the opposite convention from
// shared.CalculateRiskScore, which subtracts from 100.
func (d *CVEDetector) calculateRisk() int {
	if len(d.Results.CVEs) == 0 {
		return 0
	}
	severityWeight := map[string]int{"critical": 16, "high": 11, "medium": 6, "low": 2, "info": 1}
	score := 0
	for _, cve := range d.Results.CVEs {
		score += severityWeight[cve.Severity]
		if cve.CVSS >= 10.0 {
			score++
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

// SeverityGrade grades a CVE burden (0 = no known CVEs, 100 = saturated), so
// its bands run in the OPPOSITE direction from report.GradeForScore: a low
// score earns the good letter. It is named separately on purpose — it answers
// "how much known-CVE weight is on this target?", not "how clean is this scan?".
// Never use it to grade a 0-100 security score where higher is better.
func SeverityGrade(score int) string {
	switch {
	case score == 0:
		return "A+"
	case score <= 5:
		return "A"
	case score <= 15:
		return "B"
	case score <= 30:
		return "C"
	case score <= 50:
		return "D"
	default:
		return "F"
	}
}

// Render returns a human-readable text representation of the CVE report.
func (d *CVEDetector) Render() string {
	r := d.Results
	var b strings.Builder
	b.WriteString("\n  CVE SCAN REPORT\n")
	_, _ = fmt.Fprintf(&b, "  Target:  %s\n", r.Target)
	_, _ = fmt.Fprintf(&b, "  Scanned: %s\n", r.ScanTime.Format("2006-01-02 15:04:05"))
	_, _ = fmt.Fprintf(&b, "  CVEs:    %d found\n", len(r.CVEs))
	// Labeled "CVE burden", never "Risk": this scale runs higher-is-WORSE,
	// the opposite of the pentest score (higher-is-better) also printed as
	// "/100 (Grade: …)" elsewhere — same label, opposite meaning was the
	// audit P3 confusion. JSON keys were already distinct (cve_risk_score).
	_, _ = fmt.Fprintf(&b, "  CVE burden: %d/100 (Grade: %s; higher is worse)\n", r.RiskScore, r.Grade)
	b.WriteString(strings.Repeat("=", 72) + "\n\n")
	if len(r.CVEs) == 0 {
		b.WriteString("  No known CVEs detected.\n\n")
		return b.String()
	}
	icons := map[string]string{"critical": "[!!!]", "high": "[!!] ", "medium": "[!]  ", "low": "[i]  ", "info": "[.]  "}
	for i, cve := range r.CVEs {
		_, _ = fmt.Fprintf(&b, "  %s %s  CVSS: %.1f  %s\n", icons[cve.Severity], cve.CVEID, cve.CVSS, strings.ToUpper(cve.Severity))
		_, _ = fmt.Fprintf(&b, "     %s\n", cve.Description)
		_, _ = fmt.Fprintf(&b, "     Product: %s  Version: %s  Fixed: %s\n", cve.Product, cve.Version, cve.FixedIn)
		_, _ = fmt.Fprintf(&b, "     CWE: %s\n", cve.CWE)
		_, _ = fmt.Fprintf(&b, "     Evidence: %s\n", cve.Evidence)
		_, _ = fmt.Fprintf(&b, "     Impact: %s\n", cve.Impact)
		_, _ = fmt.Fprintf(&b, "     Remediation: %s\n", cve.Remediation)
		if len(cve.References) > 0 {
			b.WriteString("     References:\n")
			for _, ref := range cve.References {
				_, _ = fmt.Fprintf(&b, "       - %s\n", ref)
			}
		}
		if cve.PoC.Type != "" {
			_, _ = fmt.Fprintf(&b, "     PoC Type: %s\n", cve.PoC.Type)
			_, _ = fmt.Fprintf(&b, "     PoC: %s\n", cve.PoC.Description)
			if cve.PoC.Conditions != "" {
				_, _ = fmt.Fprintf(&b, "     Conditions: %s\n", cve.PoC.Conditions)
			}
			if len(cve.PoC.Steps) > 0 {
				b.WriteString("     Steps:\n")
				for j, s := range cve.PoC.Steps {
					_, _ = fmt.Fprintf(&b, "       %d. %s\n", j+1, s)
				}
			}
			if cve.PoC.Request != "" {
				b.WriteString("     Raw Request:\n")
				for _, line := range strings.Split(cve.PoC.Request, "\r\n") {
					_, _ = fmt.Fprintf(&b, "       %s\n", line)
				}
			}
			if cve.PoC.Script != "" {
				b.WriteString("     Script:\n")
				for _, line := range strings.Split(cve.PoC.Script, "\n") {
					_, _ = fmt.Fprintf(&b, "       %s\n", line)
				}
			}
		}
		if i < len(r.CVEs)-1 {
			b.WriteString("     " + strings.Repeat("-", 60) + "\n\n")
		}
	}
	b.WriteString("\n" + strings.Repeat("=", 72) + "\n")
	_, _ = fmt.Fprintf(&b, "  Total: %d CVEs  Critical: %d  High: %d  Medium: %d  Low: %d\n",
		len(r.CVEs),
		countBySeverity(r.CVEs, "critical"),
		countBySeverity(r.CVEs, "high"),
		countBySeverity(r.CVEs, "medium"),
		countBySeverity(r.CVEs, "low"))
	b.WriteString(strings.Repeat("=", 72) + "\n\n")
	return b.String()
}

func countBySeverity(cves []CVEMatch, sev string) int {
	count := 0
	for _, c := range cves {
		if c.Severity == sev {
			count++
		}
	}
	return count
}
