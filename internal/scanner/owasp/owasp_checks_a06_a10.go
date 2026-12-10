package owasp

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The per-category checks live apart from the core so a new check is one
// section in one file: A06-A10 here, A01-A05 in owasp_checks_a01_a05.go.

// --- A06: Vulnerable and Outdated Components ---

func (c *OWASPChecker) checkA06() *OWASPCategory {
	cat := c.newCategory("A06")

	resp, body := c.makeRequest("GET", "/", nil, nil)
	if resp == nil {
		return cat
	}

	server := strings.ToLower(resp.Header.Get("Server"))
	bodyLower := strings.ToLower(body)

	// Check for known vulnerable software
	vulnerableSoftware := []struct {
		name    string
		pattern string
		cve     string
	}{
		{"Apache 2.2.x", `apache/2\.2`, "CVE-2021-41773, CVE-2021-42013"},
		{"Apache 2.4.49", `apache/2\.4\.49`, "CVE-2021-41773"},
		{"Apache 2.4.50", `apache/2\.4\.50`, "CVE-2021-42013"},
		{"Nginx 0.x", `nginx/0\.`, "Multiple CVEs"},
		{"Nginx 1.0.x", `nginx/1\.0\.`, "Multiple CVEs"},
		{"PHP 5.x", `php/5\.`, "End of life, multiple CVEs"},
		{"PHP 7.0", `php/7\.0\.`, "End of life, multiple CVEs"},
		{"IIS 6.0", `microsoft-iis/6\.0`, "CVE-2017-7269"},
		{"jQuery 1.x", `jquery[/-]1\.`, "CVE-2019-11358, CVE-2020-11022"},
		{"jQuery 2.x", `jquery[/-]2\.`, "CVE-2020-11022"},
		{"WordPress", `wp-content|wp-includes`, "Check plugins for CVEs"},
		{"Joomla", `joomla`, "Check version for CVEs"},
		{"Drupal", `drupal`, "Check version for CVEs (Drupalgeddon)"},
	}

	combined := server + " " + bodyLower
	for _, vs := range vulnerableSoftware {
		re := regexp.MustCompile(vs.pattern)
		if re.MatchString(combined) {
			c.addFinding(cat,
				fmt.Sprintf("Potentially vulnerable software detected: %s (%s)", vs.name, vs.cve),
				"Update to latest stable version and check security advisories",
				"high")
		}
	}

	// Check for outdated JS libraries
	jsLibraryPatterns := []struct {
		name    string
		pattern string
	}{
		{"jQuery <3.5.0", `jquery[/-][12]\.\d+\.\d+|jquery[/-]3\.[0-4]\.`},
		{"Bootstrap <4.6.2", `bootstrap[/-][34]\.[0-5]\.`},
		{"AngularJS (1.x)", `angular[/-]1\.`},
		{"Backbone.js", `backbone[/-]\d+\.`},
		{"Underscore.js", `underscore[/-]\d+\.`},
		{"Lodash <4.17.21", `lodash[/-]4\.17\.[0-19]\.|lodash[/-]4\.16\.`},
	}

	for _, jlp := range jsLibraryPatterns {
		re := regexp.MustCompile(jlp.pattern)
		if re.MatchString(combined) {
			c.addFinding(cat,
				fmt.Sprintf("Outdated JavaScript library: %s", jlp.name),
				"Update to latest version of the library",
				"medium")
		}
	}

	// Check for vulnerable CMS endpoints
	cmsPaths := []struct {
		path    string
		cms     string
		pattern string
	}{
		{"/wp-login.php", "WordPress", "wp-login"},
		{"/xmlrpc.php", "WordPress XML-RPC", "xmlrpc"},
		{"/administrator/", "Joomla", "joomla"},
		{"/user/login", "Drupal", "drupal"},
	}

	for _, cp := range cmsPaths {
		resp2, body2 := c.makeRequest("GET", cp.path, nil, nil)
		if resp2 != nil && resp2.StatusCode == 200 {
			body2Lower := strings.ToLower(body2)
			if strings.Contains(body2Lower, cp.pattern) {
				c.addFinding(cat,
					fmt.Sprintf("CMS login page exposed: %s at %s", cp.cms, cp.path),
					"Restrict access to CMS admin panels, use VPN or IP whitelisting",
					"medium")
			}
		}
	}

	return cat
}

// --- A07: Identification and Authentication Failures ---

func (c *OWASPChecker) checkA07() *OWASPCategory {
	cat := c.newCategory("A07")

	// Check session token length and cookie security
	resp, body := c.makeRequest("GET", "/login", nil, nil)
	if resp == nil {
		resp, body = c.makeRequest("GET", "/", nil, nil)
	}

	if resp != nil {
		// Check cookies for security flags
		cookies := resp.Cookies()
		for _, cookie := range cookies {
			cookieName := strings.ToLower(cookie.Name)
			if strings.Contains(cookieName, "session") || strings.Contains(cookieName, "token") ||
				strings.Contains(cookieName, "auth") || strings.Contains(cookieName, "sid") {

				if !cookie.Secure {
					c.addFinding(cat,
						fmt.Sprintf("Session cookie '%s' missing Secure flag", cookie.Name),
						"Set Secure flag on all session cookies",
						"medium")
				}
				if !cookie.HttpOnly {
					c.addFinding(cat,
						fmt.Sprintf("Session cookie '%s' missing HttpOnly flag", cookie.Name),
						"Set HttpOnly flag to prevent XSS access to session cookies",
						"medium")
				}
				if cookie.SameSite != http.SameSiteLaxMode && cookie.SameSite != http.SameSiteStrictMode {
					c.addFinding(cat,
						fmt.Sprintf("Session cookie '%s' missing SameSite attribute", cookie.Name),
						"Set SameSite=Lax or SameSite=Strict on session cookies",
						"low")
				}
			}
		}

		// Check token length in response body
		tokenPatterns := []string{`"token":"([^"]+)"`, `"access_token":"([^"]+)"`,
			`"session":"([^"]+)"`, `set-cookie: session=([^;]+)`}
		for _, tp := range tokenPatterns {
			re := regexp.MustCompile(tp)
			matches := re.FindStringSubmatch(strings.ToLower(body))
			if len(matches) > 1 {
				token := matches[1]
				if len(token) < 16 {
					c.addFinding(cat,
						fmt.Sprintf("Session token too short: %d chars (minimum 32 recommended)", len(token)),
						"Use cryptographically random tokens of at least 128 bits (16 bytes)",
						"high")
				}
				break
			}
		}
	}

	// Brute force protection: test rapid login attempts.
	lockoutDetected := false
	attemptsReached := 0
	for i := 0; i < 20; i++ {
		resp2, body2 := c.makeRequest("POST", "/api/login",
			http.Header{"Content-Type": {"application/json"}},
			strings.NewReader(fmt.Sprintf(`{"username":"test%d","password":"wrongpass"}`, i)))
		if resp2 == nil {
			continue
		}
		// 404/405 usually means no login endpoint at this path; not evidence of
		// missing brute-force protection on an authentication flow.
		if resp2.StatusCode == http.StatusNotFound || resp2.StatusCode == http.StatusMethodNotAllowed {
			continue
		}
		attemptsReached++
		if resp2.StatusCode == 429 || resp2.StatusCode == 503 {
			lockoutDetected = true
			break
		}
		body2Lower := strings.ToLower(body2)
		if strings.Contains(body2Lower, "too many") || strings.Contains(body2Lower, "rate limit") ||
			strings.Contains(body2Lower, "temporarily locked") || strings.Contains(body2Lower, "brute force") {
			lockoutDetected = true
			break
		}
	}
	// Only claim missing brute-force protection when the login endpoint was
	// actually reached. If every attempt failed to connect, timed out, was
	// refused by the gate/WAF, or the endpoint did not exist, there is no
	// evidence either way — not a confirmed absence of protection.
	if attemptsReached > 0 && !lockoutDetected {
		c.addFinding(cat,
			"No brute force protection signal observed: 20 failed login attempts to /api/login with no lockout/rate limit response",
			"Implement account lockout, rate limiting, and CAPTCHA after failed attempts",
			"high")
	}

	// Credential stuffing / user enumeration heuristic.
	// Only run when /api/login appears to be a real auth endpoint to avoid
	// false positives on static sites (404/405 HTML pages, SPA shells, etc.).
	loginLike := false
	probeResp, probeBody := c.makeRequest("POST", "/api/login",
		http.Header{"Content-Type": {"application/json"}},
		strings.NewReader(`{"username":"__sift_probe__","password":"wrongpass"}`))
	if probeResp != nil && probeResp.StatusCode != http.StatusNotFound && probeResp.StatusCode != http.StatusMethodNotAllowed {
		ct := strings.ToLower(probeResp.Header.Get("Content-Type"))
		pb := strings.ToLower(probeBody)
		authHints := []string{"invalid", "incorrect", "password", "username", "user", "login", "credential", "token", "unauthorized", "forbidden"}
		for _, h := range authHints {
			if strings.Contains(ct, "json") || strings.Contains(pb, h) {
				// Avoid static HTML shells that just happen to contain words.
				if strings.Contains(ct, "json") || (!strings.Contains(pb, "<!doctype html") && !strings.Contains(pb, "<html")) {
					loginLike = true
					break
				}
			}
		}
	}
	if loginLike {
		commonUsers := []string{"admin", "administrator", "root", "user", "test"}
		baselineStatus := 0
		baselineBody := ""
		if probeResp != nil {
			baselineStatus = probeResp.StatusCode
			baselineBody = strings.ToLower(probeBody)
		}
		validUser := ""
		for _, u := range commonUsers {
			resp3, body3 := c.makeRequest("POST", "/api/login",
				http.Header{"Content-Type": {"application/json"}},
				strings.NewReader(fmt.Sprintf(`{"username":"%s","password":"wrongpass"}`, u)))
			if resp3 == nil {
				continue
			}
			body3Lower := strings.ToLower(body3)
			// Skip obvious non-auth/static responses.
			if resp3.StatusCode == http.StatusNotFound || resp3.StatusCode == http.StatusMethodNotAllowed {
				continue
			}
			if strings.Contains(body3Lower, "<!doctype html") || strings.Contains(body3Lower, "<html") {
				continue
			}
			genericInvalid := strings.Contains(body3Lower, "invalid credentials") || strings.Contains(body3Lower, "incorrect password") || strings.Contains(body3Lower, "user not found") || strings.Contains(body3Lower, "invalid username") || strings.Contains(body3Lower, "unknown user")
			if genericInvalid {
				continue
			}
			// Flag only when response differs meaningfully from baseline probe and looks auth-specific.
			authShape := strings.Contains(strings.ToLower(resp3.Header.Get("Content-Type")), "json") || strings.Contains(body3Lower, "password") || strings.Contains(body3Lower, "locked") || strings.Contains(body3Lower, "disabled")
			if authShape && (resp3.StatusCode != baselineStatus || (baselineBody != "" && body3Lower != baselineBody && len(body3Lower) < 500)) {
				validUser = u
				break
			}
		}
		if validUser != "" {
			c.addFindingWithConfidence(cat,
				fmt.Sprintf("User enumeration possible: '%s' returns different response than invalid users", validUser),
				"Use generic error messages that don't reveal whether username exists",
				"medium",
				"Heuristic",
				"Different status/body for an existing vs. invalid username on /api/login. Verify manually: login page exists, error messages differ per username, and this is not a static/SPA shell.",
				"", "")
		}
	}

	_ = body
	return cat
}

// --- A08: Software and Data Integrity Failures ---

func (c *OWASPChecker) checkA08() *OWASPCategory {
	cat := c.newCategory("A08")

	resp, body := c.makeRequest("GET", "/", nil, nil)
	if resp == nil {
		return cat
	}

	// Check for SRI on external scripts
	scriptRe := regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`)
	scripts := scriptRe.FindAllStringSubmatch(body, -1)
	sriRe := regexp.MustCompile(`integrity=`)

	externalScripts := 0
	sriProtected := 0
	for _, s := range scripts {
		src := s[1]
		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") ||
			strings.Contains(src, "cdn.") || strings.Contains(src, "cdnjs.") {
			externalScripts++
			if sriRe.MatchString(s[0]) {
				sriProtected++
			}
		}
	}

	if externalScripts > 0 && sriProtected == 0 {
		c.addFinding(cat,
			fmt.Sprintf("No SRI on %d external scripts", externalScripts),
			"Add integrity attribute to all external script tags",
			"medium")
	} else if externalScripts > 0 && sriProtected < externalScripts {
		c.addFinding(cat,
			fmt.Sprintf("SRI missing on %d of %d external scripts", externalScripts-sriProtected, externalScripts),
			"Add integrity attribute to all external script tags",
			"low")
	}

	// Check for insecure deserialization indicators
	// Look for common patterns in API responses
	apiResp, apiBody := c.makeRequest("GET", "/api/", nil, nil)
	if apiResp != nil {
		apiBodyLower := strings.ToLower(apiBody)
		deserializePatterns := []string{
			"java.deserialization", "pickle", "marshal.loads",
			"yaml.load", "unserialize", "object deserialization",
		}
		for _, dp := range deserializePatterns {
			if strings.Contains(apiBodyLower, dp) {
				c.addFinding(cat,
					fmt.Sprintf("Insecure deserialization indicator found: %s", dp),
					"Use safe deserialization methods. Avoid deserializing untrusted data",
					"high")
				break
			}
		}
	}

	// Check for CI/CD pipeline exposure
	cicdPaths := []string{
		"/.git/config", "/.git/HEAD",
		"/.env", "/.env.local", "/.env.production",
		"/docker-compose.yml", "/Dockerfile",
		"/.github/workflows/", "/.gitlab-ci.yml",
		"/Jenkinsfile", "/.circleci/config.yml",
		"/.travis.yml", "/bitbucket-pipelines.yml",
	}

	for _, cp := range cicdPaths {
		resp2, body2 := c.makeRequest("GET", cp, nil, nil)
		if resp2 != nil && resp2.StatusCode == 200 {
			body2Lower := strings.ToLower(body2)
			if strings.Contains(body2Lower, "database") || strings.Contains(body2Lower, "password") ||
				strings.Contains(body2Lower, "secret") || strings.Contains(body2Lower, "api_key") ||
				strings.Contains(body2Lower, "[core]") || strings.Contains(body2Lower, "ref:") ||
				strings.Contains(body2Lower, "version:") || strings.Contains(body2Lower, "build") {
				c.addFinding(cat,
					fmt.Sprintf("CI/CD or configuration file exposed: %s", cp),
					"Restrict access to configuration and CI/CD files",
					"high")
			}
		}
	}

	return cat
}

// --- A09: Security Logging and Monitoring Failures ---

func (c *OWASPChecker) checkA09() *OWASPCategory {
	cat := c.newCategory("A09")

	// Test for verbose error messages
	errorTriggers := []struct {
		path    string
		method  string
		body    string
		headers http.Header
	}{
		{"/api/users/'", "GET", "", nil},
		{"/api/login", "POST", `{"username":"test","password":"test"}`, nil},
		{"/nonexistent-endpoint-xyz", "GET", "", nil},
		{"/api/users/99999999", "GET", "", nil},
		{"/api/search?q=", "GET", "", nil},
	}

	verboseErrors := 0
	for _, et := range errorTriggers {
		var bodyReader io.Reader
		if et.body != "" {
			bodyReader = strings.NewReader(et.body)
		}
		if et.headers == nil {
			et.headers = http.Header{"Content-Type": {"application/json"}}
		}
		resp, body := c.makeRequest(et.method, et.path, et.headers, bodyReader)
		if resp != nil && resp.StatusCode >= 400 {
			bodyLower := strings.ToLower(body)
			verbosePatterns := []string{
				"stack trace", "traceback", "exception",
				"file:", "line:", "column:",
				"query:", "sql", "mysql", "postgresql",
				"internal server error", "debug",
			}
			for _, vp := range verbosePatterns {
				if strings.Contains(bodyLower, vp) {
					verboseErrors++
					break
				}
			}
		}
	}

	if verboseErrors > 0 {
		c.addFinding(cat,
			fmt.Sprintf("Verbose error messages detected on %d endpoints (information leakage)", verboseErrors),
			"Use generic error messages. Log detailed errors server-side only",
			"medium")
	}

	// Check for error pages that leak server info
	resp, body := c.makeRequest("GET", "/nonexistent-page-12345", nil, nil)
	if resp != nil && resp.StatusCode >= 400 {
		bodyLower := strings.ToLower(body)
		leakPatterns := []string{"nginx/", "apache/", "php/", "asp.net", "express",
			"x-powered-by", "server version", "runtime version"}
		for _, lp := range leakPatterns {
			if strings.Contains(bodyLower, lp) {
				c.addFinding(cat,
					"Custom error page leaks server technology information",
					"Configure generic error pages that don't reveal technology stack",
					"low")
				break
			}
		}
	}

	// Check for logging/monitoring endpoints
	loggingPaths := []string{
		"/health", "/healthz", "/status", "/metrics",
		"/debug/vars", "/debug/pprof", "/actuator",
	}

	for _, lp := range loggingPaths {
		resp2, body2 := c.makeRequest("GET", lp, nil, nil)
		if resp2 != nil && resp2.StatusCode == 200 {
			body2Lower := strings.ToLower(body2)
			if strings.Contains(body2Lower, "uptime") || strings.Contains(body2Lower, "healthy") ||
				strings.Contains(body2Lower, "version") || strings.Contains(body2Lower, "goroutines") ||
				strings.Contains(body2Lower, "heap") || strings.Contains(body2Lower, "memstats") {
				c.addFinding(cat,
					fmt.Sprintf("Monitoring/debug endpoint exposed: %s", lp),
					"Restrict monitoring endpoints to internal network only",
					"low")
			}
		}
	}

	return cat
}

// --- A10: Server-Side Request Forgery (SSRF) ---

func (c *OWASPChecker) checkA10() *OWASPCategory {
	cat := c.newCategory("A10")

	// URL parameters to test for SSRF
	urlParams := []string{"url", "uri", "link", "href", "src", "dest", "redirect",
		"next", "return", "callback", "webhook", "fetch", "load", "page"}

	internalTargets := []struct {
		url     string
		pattern string
	}{
		{"http://127.0.0.1", "(root:x:0:0|uid=|localhost)"},
		{"http://localhost", "(root:x:0:0|uid=|localhost)"},
		{"http://[::1]", "(root:x:0:0|uid=)"},
		{"http://169.254.169.254/latest/meta-data/", "(ami-id|instance-id|local-ipv4)"},
		{"http://169.254.169.254/latest/dynamic/instance-identity/document", "(accountId|instanceId|region)"},
		{"http://100.100.100.200/latest/meta-data/", "(instance-id|image-id)"},
		{"http://169.254.169.254/metadata/identity/oauth2/token", "(access_token|expires_in)"},
		{"http://127.0.0.1:8080", "(root:x:0:0|uid=|jenkins|gitlab)"},
		{"http://127.0.0.1:3000", "(root:x:0:0|uid=|express|react)"},
		{"http://127.0.0.1:5432", "(postgres|PostgreSQL)"},
		{"http://127.0.0.1:3306", "(MySQL|mysql)"},
		{"http://127.0.0.1:6379", "(redis_version|redis)"},
		{"http://0.0.0.0", "(root:x:0:0|uid=|localhost)"},
	}

	for _, param := range urlParams {
		for _, target := range internalTargets {
			testURL := fmt.Sprintf("/?%s=%s", param, url.QueryEscape(target.url))
			resp, body := c.makeRequest("GET", testURL, nil, nil)
			if resp != nil {
				re := regexp.MustCompile(target.pattern)
				if re.MatchString(body) {
					c.addFinding(cat,
						fmt.Sprintf("SSRF in parameter '%s': internal resource %s accessible", param, target.url),
						"Validate and sanitize URL inputs. Use allowlists for permitted domains",
						"critical")
					return cat
				}
			}
		}
	}

	// Test file:// protocol
	filePayloads := []string{
		"file:///etc/passwd",
		"file:///proc/self/environ",
		"file:///c:/windows/system32/drivers/etc/hosts",
	}

	for _, fp := range filePayloads {
		resp, body := c.makeRequest("GET",
			fmt.Sprintf("/?url=%s", url.QueryEscape(fp)), nil, nil)
		if resp != nil {
			if strings.Contains(body, "root:x:0:0") || strings.Contains(body, "PATH=") {
				c.addFinding(cat,
					fmt.Sprintf("SSRF via file:// protocol: %s accessible", fp),
					"Block file:// protocol in URL inputs",
					"critical")
				return cat
			}
		}
	}

	// Test gopher:// protocol
	gopherPayloads := []string{
		"gopher://127.0.0.1:6379/_INFO",
		"gopher://127.0.0.1:11211/_stats",
	}

	for _, gp := range gopherPayloads {
		resp, bodyStr := func() (*http.Response, string) {
			r, b := c.makeRequest("GET",
				fmt.Sprintf("/?url=%s", url.QueryEscape(gp)), nil, nil)
			return r, b
		}()
		if resp != nil && resp.StatusCode == 200 {
			if strings.Contains(bodyStr, "redis_version") || strings.Contains(bodyStr, "STAT") ||
				strings.Contains(bodyStr, "OK") {
				c.addFinding(cat,
					fmt.Sprintf("SSRF via gopher:// protocol: %s reachable", gp),
					"Block gopher:// and other dangerous protocols in URL inputs",
					"critical")
				return cat
			}
		}
	}

	return cat
}
