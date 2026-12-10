package owasp

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The per-category checks live apart from the core so a new check is one
// section in one file: A01-A05 here, A06-A10 in owasp_checks_a06_a10.go.

// --- A01: Broken Access Control ---

func (c *OWASPChecker) checkA01() *OWASPCategory {
	cat := c.newCategory("A01")

	// Test IDOR: access different user IDs without auth
	idorPaths := []string{"/api/users/1", "/api/users/2", "/api/users/3"}
	responses := make([]int, 0)
	for _, p := range idorPaths {
		resp, _ := c.makeRequest("GET", p, nil, nil)
		if resp != nil {
			responses = append(responses, resp.StatusCode)
		}
	}
	if len(responses) > 0 {
		allSame := true
		for _, s := range responses {
			if s != responses[0] {
				allSame = false
				break
			}
		}
		if allSame && responses[0] == 200 {
			c.addFinding(cat,
				"Potential IDOR: multiple user endpoints return 200 without authentication",
				"Implement proper authorization checks on all API endpoints",
				"high")
		}
	}

	// Test admin endpoints without auth
	adminPaths := []string{"/admin", "/admin/dashboard", "/api/admin", "/wp-admin", "/administrator"}
	for _, p := range adminPaths {
		resp, body := c.makeRequest("GET", p, nil, nil)
		if resp != nil && resp.StatusCode == 200 {
			lowerBody := strings.ToLower(body)
			if strings.Contains(lowerBody, "dashboard") || strings.Contains(lowerBody, "admin panel") ||
				strings.Contains(lowerBody, "welcome") || strings.Contains(lowerBody, "control panel") {
				c.addFinding(cat,
					fmt.Sprintf("Admin endpoint accessible without auth: %s", p),
					"Restrict admin endpoints to authenticated and authorized users only",
					"critical")
				break
			}
		}
	}

	// Test CORS misconfiguration
	resp, _ := c.makeRequest("GET", "/", http.Header{
		"Origin": {"https://evil.com"},
	}, nil)
	if resp != nil {
		acao := resp.Header.Get("Access-Control-Allow-Origin")
		if acao == "*" || acao == "https://evil.com" {
			c.addFinding(cat,
				fmt.Sprintf("Permissive CORS: Access-Control-Allow-Origin = %s", acao),
				"Restrict CORS to specific trusted origins",
				"medium")
		}
	}

	// Test directory listing
	listPaths := []string{"/images", "/static", "/assets", "/uploads", "/files"}
	for _, p := range listPaths {
		resp, body := c.makeRequest("GET", p, nil, nil)
		if resp != nil && resp.StatusCode == 200 {
			lowerBody := strings.ToLower(body)
			if strings.Contains(lowerBody, "index of") || strings.Contains(lowerBody, "<title>directory listing") {
				c.addFinding(cat,
					fmt.Sprintf("Directory listing enabled at %s", p),
					"Disable directory listing in web server configuration",
					"medium")
				break
			}
		}
	}

	// Sensitive file exposure (.git, .env, config, etc.)
	sensitivePaths := []string{
		"/.git/config", "/.env", "/.env.local", "/web.config",
		"/.htaccess", "/config.php", "/.env.production",
		"/.git/HEAD", "/.svn/wc.db", "/.idea/workspace.xml",
	}
	for _, p := range sensitivePaths {
		resp, body := c.makeRequest("GET", p, nil, nil)
		if resp != nil && resp.StatusCode == 200 {
			lowerBody := strings.ToLower(body)
			sensitive := false
			switch {
			case strings.Contains(lowerBody, "repository") || strings.Contains(lowerBody, "core.repositoryformatversion"):
				sensitive = true
			case strings.Contains(lowerBody, "database_url") || strings.Contains(lowerBody, "secret_key") ||
				strings.Contains(lowerBody, "api_key") || strings.Contains(lowerBody, "password"):
				sensitive = true
			case strings.Contains(lowerBody, "<configuration") || strings.Contains(lowerBody, "connectionstrings"):
				sensitive = true
			case strings.Contains(lowerBody, "RewriteEngine") || strings.Contains(lowerBody, "Options"):
				sensitive = true
			}
			if sensitive {
				c.addFinding(cat,
					fmt.Sprintf("Sensitive file exposed: %s", p),
					"Restrict access to sensitive configuration and version-control files",
					"critical")
				break
			}
		}
	}

	return cat
}

// --- A02: Cryptographic Failures ---

func (c *OWASPChecker) checkA02() *OWASPCategory {
	cat := c.newCategory("A02")

	// Check HTTPS enforcement. This probe has to speak plain HTTP even when
	// the target is https://, so it builds its own base URL — but it goes
	// through makeRequestURL, not a private http.Client. A private client
	// skipped the safety gate entirely: scope, rate, budget and dry-run were
	// all bypassed for this one request on every scan.
	httpTarget := c.Target
	if !strings.HasPrefix(httpTarget, "http://") {
		httpTarget = "http://" + strings.TrimPrefix(strings.TrimPrefix(c.Target, "https://"), "http://")
	}
	if resp, _ := c.makeRequestURL("GET", httpTarget, "/", nil, nil); resp != nil {
		if code := resp.StatusCode; code != 301 && code != 302 &&
			code != 307 && code != 308 {
			c.addFinding(cat,
				"HTTP does not redirect to HTTPS",
				"Configure HTTP to HTTPS redirect (301/308 permanent)",
				"high")
		}
	}

	// Check HSTS header. HSTS is only meaningful/served in an HTTPS context;
	// flagging it on plain-HTTP targets is misleading (browsers ignore it).
	resp, pageBody := c.makeRequest("GET", "/", nil, nil)
	if resp != nil {
		hsts := resp.Header.Get("Strict-Transport-Security")
		if strings.HasPrefix(strings.ToLower(c.Target), "https://") {
			if hsts == "" {
				c.addFinding(cat,
					"HSTS header missing",
					"Add Strict-Transport-Security header with max-age >= 31536000",
					"high")
			} else {
				re := regexp.MustCompile(`max-age=(\d+)`)
				matches := re.FindStringSubmatch(hsts)
				if len(matches) > 1 {
					maxAge, _ := strconv.Atoi(matches[1])
					if maxAge < 31536000 {
						c.addFinding(cat,
							fmt.Sprintf("HSTS max-age too low: %d (minimum 31536000)", maxAge),
							"Increase HSTS max-age to at least 31536000 (1 year)",
							"medium")
					}
				}
			}
		}

		// Check mixed content (body already read by makeRequest). Only an
		// HTTPS page can have mixed content.
		if strings.HasPrefix(strings.ToLower(c.Target), "https://") {
			httpRefs := regexp.MustCompile(`src=["']http://`).FindAllString(pageBody, -1)
			if len(httpRefs) > 0 {
				c.addFinding(cat,
					fmt.Sprintf("Mixed content detected: %d HTTP resources on HTTPS page", len(httpRefs)),
					"Use HTTPS for all resources or use protocol-relative URLs",
					"medium")
			}
		}
	}

	// Check TLS version (try connecting with deprecated versions)
	host := c.extractHost()
	port := c.extractPort()
	if host != "" && port > 0 {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		for _, tv := range []struct {
			name string
			min  uint16
			max  uint16
		}{
			{"TLS 1.0", tls.VersionTLS10, tls.VersionTLS10},
			{"TLS 1.1", tls.VersionTLS11, tls.VersionTLS11},
		} {
			config := &tls.Config{
				InsecureSkipVerify: c.InsecureTLS, // #nosec G402 -- only when this checker explicitly opted out
				MinVersion:         tv.min,
				MaxVersion:         tv.max,
			}
			conn, err := tls.DialWithDialer(
				&net.Dialer{Timeout: 5 * time.Second, Control: c.DialControl},
				"tcp", addr, config,
			)
			if err == nil {
				_ = conn.Close()
				c.addFinding(cat,
					fmt.Sprintf("Deprecated TLS version supported: %s", tv.name),
					fmt.Sprintf("Disable %s and enforce TLS 1.2 or higher", tv.name),
					"high")
			}
		}
	}

	// Cookie security flags (only meaningful when Set-Cookie is present)
	if resp != nil {
		cookies := resp.Header.Values("Set-Cookie")
		for _, cookie := range cookies {
			lower := strings.ToLower(cookie)
			if !strings.Contains(lower, "httponly") {
				c.addFinding(cat,
					"Cookie missing HttpOnly flag",
					"Set HttpOnly on all session/sensitive cookies",
					"medium")
				break
			}
			if !strings.Contains(lower, "secure") {
				c.addFinding(cat,
					"Cookie missing Secure flag",
					"Set Secure flag on all session/sensitive cookies (HTTPS only)",
					"medium")
				break
			}
			if !strings.Contains(lower, "samesite") {
				c.addFinding(cat,
					"Cookie missing SameSite attribute",
					"Set SameSite=Lax or Strict on session cookies",
					"low")
				break
			}
		}
	}

	return cat
}

// --- A03: Injection ---

func (c *OWASPChecker) checkA03() *OWASPCategory {
	cat := c.newCategory("A03")

	// SQL Injection
	sqlPayloads := []struct {
		param   string
		payload string
		pattern string
	}{
		{"id", "1' OR '1'=",
			"(sql syntax|mysql|ora-|postgresql|sqlite|unclosed quotation|quoted string not properly terminated)"},
		{"search", "' UNION SELECT NULL--",
			"(sql syntax|mysql|ora-|postgresql|sqlite|unclosed quotation|quoted string not properly terminated|syntax error)"},
		{"q", "1; SELECT 1",
			"(sql syntax|mysql|ora-|postgresql|sqlite)"},
		{"user", "admin'--",
			"(sql syntax|mysql|ora-|postgresql|sqlite|unclosed quotation|quoted string not properly terminated)"},
	}

	for _, sp := range sqlPayloads {
		resp, body := c.makeRequest("GET",
			fmt.Sprintf("/?%s=%s", sp.param, url.QueryEscape(sp.payload)),
			nil, nil)
		if resp != nil {
			bodyLower := strings.ToLower(body)
			re := regexp.MustCompile(sp.pattern)
			if re.MatchString(bodyLower) {
				c.addFinding(cat,
					fmt.Sprintf("SQL Injection in parameter '%s': error/message exposed", sp.param),
					"Use parameterized queries/prepared statements. Never concatenate user input into SQL",
					"critical")
				break
			}
		}
	}

	// XSS
	xssPayloads := []struct {
		param   string
		payload string
	}{
		{"q", "<script>alert(1)</script>"},
		{"name", "<img src=x onerror=alert(1)>"},
		{"input", "'-alert(1)-'"},
		{"ref", "<svg/onload=alert(1)>"},
	}

	for _, xp := range xssPayloads {
		resp, body := c.makeRequest("GET",
			fmt.Sprintf("/?%s=%s", xp.param, url.QueryEscape(xp.payload)),
			nil, nil)
		if resp != nil && strings.Contains(body, xp.payload) {
			c.addFinding(cat,
				fmt.Sprintf("Reflected XSS in parameter '%s': payload reflected in response", xp.param),
				"Implement output encoding/escaping and Content-Security-Policy header",
				"high")
			break
		}
	}

	// Command Injection
	cmdPayloads := []struct {
		param   string
		payload string
		pattern string
	}{
		{"host", "127.0.0.1; ls",
			`(uid=\d+|gid=\d+|root:[^:]*:0:0:|total \d+|/bin/(ba)?sh\b)`},
		{"ip", "127.0.0.1|cat /etc/passwd",
			`(root:[^:]*:0:0:|uid=\d+|gid=\d+)`},
		{"cmd", "; id",
			"(uid=|gid=)"},
	}

	for _, cp := range cmdPayloads {
		resp, body := c.makeRequest("GET",
			fmt.Sprintf("/?%s=%s", cp.param, url.QueryEscape(cp.payload)),
			nil, nil)
		if resp != nil {
			re := regexp.MustCompile(cp.pattern)
			if re.MatchString(body) {
				c.addFinding(cat,
					fmt.Sprintf("OS Command Injection in parameter '%s'", cp.param),
					"Never pass user input to system commands. Use safe APIs instead",
					"critical")
				break
			}
		}
	}

	// LDAP Injection
	ldapPayloads := []string{"*()|&'", "*)(objectClass=*"}
	for _, lp := range ldapPayloads {
		resp, body := c.makeRequest("GET",
			fmt.Sprintf("/?user=%s", url.QueryEscape(lp)),
			nil, nil)
		if resp != nil {
			bodyLower := strings.ToLower(body)
			if strings.Contains(bodyLower, "ldap") || strings.Contains(bodyLower, "bind") ||
				strings.Contains(bodyLower, "dn:") {
				c.addFinding(cat,
					"LDAP Injection possible in authentication parameter",
					"Use parameterized LDAP queries and validate/escape user input",
					"high")
				break
			}
		}
	}

	// NoSQL Injection
	nosqlPayloads := []string{
		`{"username": {"$gt": ""}, "password": {"$gt": ""}}`,
		`{"$ne": ""}`,
	}

	for _, np := range nosqlPayloads {
		headers := http.Header{"Content-Type": {"application/json"}}
		resp, body := c.makeRequest("POST", "/api/login",
			headers, strings.NewReader(np))
		if resp != nil && resp.StatusCode == 200 {
			bodyLower := strings.ToLower(body)
			if strings.Contains(bodyLower, "token") || strings.Contains(bodyLower, "success") ||
				strings.Contains(bodyLower, "welcome") || strings.Contains(bodyLower, "dashboard") {
				c.addFinding(cat,
					"NoSQL Injection: authentication bypass via NoSQL operator",
					"Validate input types, use strict queries, and reject unexpected types",
					"critical")
				break
			}
		}
	}

	return cat
}

// --- A04: Insecure Design ---

func (c *OWASPChecker) checkA04() *OWASPCategory {
	cat := c.newCategory("A04")

	// Rate limiting test: send rapid requests. Only claim "no rate limiting"
	// when every probe actually reached the server and succeeded; timeouts,
	// refusals, or WAF/rate-limit blocks (e.g. 429/403) are not evidence of
	// an unprotected endpoint.
	allowedCount, responded := 0, 0
	for i := 0; i < 50; i++ {
		resp, _ := c.makeRequest("GET", "/", nil, nil)
		if resp == nil {
			continue
		}
		responded++
		if resp.StatusCode == 200 {
			allowedCount++
		}
	}
	if responded == 50 && allowedCount == 50 {
		c.addFinding(cat,
			"No rate limiting detected: 50/50 rapid requests succeeded",
			"Implement rate limiting (e.g., 100 requests/minute per IP)",
			"medium")
	}

	// Business logic: test price manipulation in POST
	payloads := []string{
		`{"item":"test","price":-1}`,
		`{"item":"test","price":0}`,
		`{"item":"test","discount":999}`,
	}
	for _, p := range payloads {
		resp, body := c.makeRequest("POST", "/api/order",
			http.Header{"Content-Type": {"application/json"}},
			strings.NewReader(p))
		if resp != nil && resp.StatusCode == 200 {
			bodyLower := strings.ToLower(body)
			if strings.Contains(bodyLower, "success") || strings.Contains(bodyLower, "created") ||
				strings.Contains(bodyLower, "confirmed") {
				c.addFinding(cat,
					"Business logic flaw: order with manipulated price accepted",
					"Validate all business logic server-side. Never trust client-side price/quantity",
					"high")
				break
			}
		}
	}

	// Function-level access control: test common admin endpoints without auth
	adminAPIs := []string{
		"/api/admin/users",
		"/api/admin/config",
		"/api/internal/debug",
		"/api/v1/admin/settings",
	}
	for _, api := range adminAPIs {
		resp, body := c.makeRequest("GET", api, nil, nil)
		if resp != nil && resp.StatusCode == 200 {
			bodyLower := strings.ToLower(body)
			if strings.Contains(bodyLower, "user") || strings.Contains(bodyLower, "admin") ||
				strings.Contains(bodyLower, "config") || strings.Contains(bodyLower, "setting") {
				c.addFinding(cat,
					fmt.Sprintf("Function-level access control missing: %s accessible without auth", api),
					"Enforce authorization checks on every function/endpoint",
					"high")
				break
			}
		}
	}

	return cat
}

// --- A05: Security Misconfiguration ---

func (c *OWASPChecker) checkA05() *OWASPCategory {
	cat := c.newCategory("A05")

	// Default credentials
	defaultCreds := []struct {
		user string
		pass string
	}{
		{"admin", "admin"},
		{"admin", "password"},
		{"root", "root"},
		{"admin", "123456"},
		{"test", "test"},
	}

	for _, dc := range defaultCreds {
		loginData := fmt.Sprintf(`{"username":"%s","password":"%s"}`, dc.user, dc.pass)
		resp, body := c.makeRequest("POST", "/api/login",
			http.Header{"Content-Type": {"application/json"}},
			strings.NewReader(loginData))
		if resp != nil && resp.StatusCode == 200 {
			bodyLower := strings.ToLower(body)
			if strings.Contains(bodyLower, "token") || strings.Contains(bodyLower, "success") ||
				strings.Contains(bodyLower, "session") {
				c.addFinding(cat,
					fmt.Sprintf("Default credentials accepted: %s/%s", dc.user, dc.pass),
					"Change all default credentials immediately and enforce strong password policy",
					"critical")
				break
			}
		}
	}

	// Unnecessary HTTP methods
	dangerousMethods := []string{"TRACE", "TRACK", "DEBUG", "CONNECT"}
	for _, method := range dangerousMethods {
		resp, _ := c.makeRequest(method, "/", nil, nil)
		if resp != nil && resp.StatusCode != 405 && resp.StatusCode != 403 &&
			resp.StatusCode != 501 && resp.StatusCode != 400 {
			c.addFinding(cat,
				fmt.Sprintf("Dangerous HTTP method allowed: %s", method),
				fmt.Sprintf("Disable %s method in web server configuration", method),
				"medium")
			break
		}
	}

	// Server version disclosure
	resp, body := c.makeRequest("GET", "/", nil, nil)
	if resp != nil {
		server := resp.Header.Get("Server")
		if server != "" {
			versionRe := regexp.MustCompile(`[\d]+\.[\d]+[\.\d]*`)
			if versionRe.MatchString(server) {
				c.addFinding(cat,
					fmt.Sprintf("Server version disclosed: %s", server),
					"Remove version information from Server header",
					"low")
			}
		}

		xPowered := resp.Header.Get("X-Powered-By")
		if xPowered != "" {
			c.addFinding(cat,
				fmt.Sprintf("X-Powered-By header disclosed: %s", xPowered),
				"Remove X-Powered-By header",
				"low")
		}
	}

	// Directory traversal
	traversalPaths := []string{
		"/../../../../etc/passwd",
		"/..%2f..%2f..%2fetc/passwd",
		"/static/../../../etc/passwd",
		"/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
	}
	for _, tp := range traversalPaths {
		resp, body := c.makeRequest("GET", tp, nil, nil)
		if resp != nil && resp.StatusCode == 200 {
			if strings.Contains(body, "root:x:0:0") || strings.Contains(body, "root:*:0:0") {
				c.addFinding(cat,
					"Directory traversal: /etc/passwd accessible via path traversal",
					"Sanitize file paths and use chroot/sandboxing",
					"critical")
				break
			}
		}
	}

	// Open ports (best-effort exposure signal). For loopback targets this is
	// ambiguous: local services may be reachable on the host but not exposed by
	// the target application or to the network. Skip to avoid misattribution.
	host := c.extractHost()
	if host != "" && !isLoopbackHost(host) {
		importantPorts := []struct {
			port int
			name string
		}{
			{21, "FTP"},
			{23, "Telnet"},
			{445, "SMB"},
			{1433, "MSSQL"},
			{3306, "MySQL"},
			{5432, "PostgreSQL"},
			{6379, "Redis"},
			{27017, "MongoDB"},
		}
		for _, ip := range importantPorts {
			addr := net.JoinHostPort(host, strconv.Itoa(ip.port))
			// The port probe must honour the same dial-time authorization check
			// as every other socket this scan opens; a bare net.DialTimeout
			// would let a DNS-rebound address escape the Gate's scope decision.
			dialer := &net.Dialer{Timeout: 2 * time.Second, Control: c.DialControl}
			conn, err := dialer.Dial("tcp", addr)
			if err == nil {
				_ = conn.Close()
				c.addFinding(cat,
					fmt.Sprintf("Database/service port reachable on target host: %s (port %d)", ip.name, ip.port),
					fmt.Sprintf("Restrict port %d (%s) to trusted networks or block external access via firewall if not required", ip.port, ip.name),
					"high")
			}
		}
	}

	// Debug mode
	if resp != nil {
		bodyLower := strings.ToLower(body)
		debugIndicators := []string{"stack trace", "debug mode", "debug=true",
			"traceback", "exception in", "runtime error", "panic:"}
		for _, di := range debugIndicators {
			if strings.Contains(bodyLower, di) {
				c.addFinding(cat,
					"Debug information exposed in HTTP response",
					"Disable debug mode in production environment",
					"medium")
				break
			}
		}
	}

	// Missing security headers
	if resp != nil {
		if resp.Header.Get("X-Frame-Options") == "" && resp.Header.Get("Content-Security-Policy") == "" {
			c.addFinding(cat,
				"Missing X-Frame-Options and Content-Security-Policy headers",
				"Add X-Frame-Options (DENY/SAMEORIGIN) and CSP to prevent clickjacking",
				"medium")
		}
		if resp.Header.Get("X-Content-Type-Options") == "" {
			c.addFinding(cat,
				"Missing X-Content-Type-Options: nosniff header",
				"Add X-Content-Type-Options: nosniff to prevent MIME sniffing",
				"low")
		}
		if resp.Header.Get("Referrer-Policy") == "" {
			c.addFinding(cat,
				"Missing Referrer-Policy header",
				"Add Referrer-Policy to control referrer information leakage",
				"low")
		}
	}

	return cat
}

// --- A06: Vulnerable and Outdated Components ---
