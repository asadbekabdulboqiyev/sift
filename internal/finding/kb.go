package finding

// kb.go - deep links from a finding to the Sift Knowledge Base.
//
// The portal (website/kb/) explains each vulnerability family: how attackers
// use it, a copy-paste fix and the Sift command that verifies the fix. A
// finding carries the exact anchor so a reader goes from "what did Sift find?"
// to "what do I do about it?" in one click.
//
// The base URL is deployment-specific, so it comes from SIFT_KB_URL and falls
// back to the public portal. A finding that matches no known family gets no
// link rather than a link to the wrong page.

import (
	"os"
	"strings"
)

// DefaultKBBaseURL is the public portal used when SIFT_KB_URL is unset.
const DefaultKBBaseURL = "https://siftcybersecurity.netlify.app"

// KBBaseURL returns the configured portal base URL without a trailing slash.
func KBBaseURL() string {
	base := strings.TrimSpace(os.Getenv("SIFT_KB_URL"))
	if base == "" {
		return DefaultKBBaseURL
	}
	return strings.TrimRight(base, "/")
}

// kbRules maps a finding to an anchor. Order matters: the first match wins,
// and the more specific families are checked before the generic ones (a
// finding titled "Missing CSP allows XSS" is a CSP finding).
var kbRules = []struct {
	slug     string
	keywords []string
	cwes     []string
}{
	// Injection and execution families first: their keywords are the most
	// specific, and a generic "sql" or "xss" rule would otherwise swallow
	// titles such as "NoSQL injection".
	{"command-injection", []string{"command injection", "os command", "shell injection", "argument injection"}, []string{"CWE-78", "CWE-77"}},
	{"ssti", []string{"template injection", "ssti", "server-side template"}, []string{"CWE-1336"}},
	{"xxe", []string{"xxe", "xml external entity", "external entity"}, []string{"CWE-611"}},
	{"nosql-injection", []string{"nosql", "mongo injection"}, []string{"CWE-943"}},
	{"sql-injection", []string{"sql injection", "sqli"}, []string{"CWE-89"}},
	{"ldap-injection", []string{"ldap"}, []string{"CWE-90"}},
	{"xpath-injection", []string{"xpath"}, []string{"CWE-643"}},
	{"insecure-deserialization", []string{"deserialization", "deserialize", "unserialize", "pickle", "objectinputstream"}, []string{"CWE-502"}},
	{"path-traversal", []string{"path traversal", "directory traversal", "zip slip", "../"}, []string{"CWE-22", "CWE-23"}},
	{"file-upload", []string{"file upload", "unrestricted upload", "upload"}, []string{"CWE-434"}},
	{"ssrf", []string{"ssrf", "server-side request"}, []string{"CWE-918"}},
	{"csrf", []string{"csrf", "cross-site request forgery"}, []string{"CWE-352"}},
	{"broken-access-control", []string{"idor", "insecure direct object", "broken access control", "access control", "authorization bypass", "privilege escalation"}, []string{"CWE-639", "CWE-863", "CWE-285"}},
	{"open-redirect", []string{"open redirect", "unvalidated redirect", "redirect_uri"}, []string{"CWE-601"}},
	{"exposed-env-git", []string{".env", ".git", "exposed secret", "source disclosure", "backup file", "sensitive file"}, []string{"CWE-538", "CWE-200"}},
	{"default-credentials", []string{"default credential", "default password", "weak password", "admin:admin", "factory password"}, []string{"CWE-1392", "CWE-1188", "CWE-798"}},
	{"session-management", []string{"session fixation", "session token", "predictable session", "session id", "logout"}, []string{"CWE-384", "CWE-613"}},
	{"cookie-flags", []string{"cookie flag", "httponly", "samesite", "secure flag", "cookie without"}, []string{"CWE-1004", "CWE-614", "CWE-565"}},
	{"jwt", []string{"jwt", "json web token", "alg:none", "bearer token"}, []string{"CWE-347", "CWE-345"}},
	{"subdomain-takeover", []string{"subdomain takeover", "dangling", "unclaimed"}, []string{"CWE-350"}},
	{"dns-zone-transfer", []string{"zone transfer", "axfr"}, nil},
	{"email-spoofing", []string{"spf", "dmarc", "dkim", "email spoof"}, []string{"CWE-290"}},
	{"exposed-admin-panel", []string{"admin panel", "phpmyadmin", "exposed admin", "jenkins", "actuator"}, []string{"CWE-284"}},
	{"graphql-introspection", []string{"graphql", "introspection"}, nil},
	{"host-header-injection", []string{"host header", "host injection"}, []string{"CWE-644"}},
	{"request-smuggling", []string{"smuggling"}, []string{"CWE-444"}},
	{"cache-poisoning", []string{"cache poisoning", "web cache"}, nil},
	{"websocket-insecure", []string{"websocket", "ws://", "cross-site websocket"}, []string{"CWE-1385"}},
	{"missing-csp", []string{"content-security-policy", "content security policy", "csp"}, []string{"CWE-693", "CWE-1021"}},
	{"clickjacking", []string{"clickjacking", "x-frame-options", "frame-ancestors"}, []string{"CWE-1021"}},
	{"missing-hsts", []string{"strict-transport-security", "hsts", "transport security"}, []string{"CWE-319"}},
	{"weak-tls", []string{"tls", "ssl", "cipher", "certificate expired", "weak protocol", "self-signed"}, []string{"CWE-327", "CWE-326", "CWE-295"}},
	{"cors", []string{"cors", "cross-origin", "access-control-allow-origin"}, []string{"CWE-942"}},
	{"security-headers", []string{"x-content-type-options", "referrer-policy", "permissions-policy", "security header"}, []string{"CWE-693"}},
	{"mixed-content", []string{"mixed content"}, nil},
	{"missing-sri", []string{"subresource integrity", "sri", "integrity attribute"}, []string{"CWE-353"}},
	{"vulnerable-components", []string{"outdated component", "vulnerable dependency", "outdated dependency", "cve-"}, []string{"CWE-1104"}},
	{"debug-mode", []string{"debug mode", "debug endpoint", "pprof", "django debug"}, []string{"CWE-489"}},
	{"directory-listing", []string{"directory listing", "autoindex", "index of /"}, []string{"CWE-548"}},
	{"information-disclosure", []string{"information disclosure", "server banner", "version disclosure", "stack trace", "x-powered-by"}, []string{"CWE-200"}},
	{"http-methods", []string{"http method", "trace method", "put method", "options method"}, []string{"CWE-650"}},
	{"xss", []string{"xss", "cross-site script", "cross site script"}, []string{"CWE-79"}},
	{"rate-limit", []string{"rate limit", "capacity limit", "breaking point", "ddos", "exhaust", "too many requests"}, []string{"CWE-770", "CWE-799"}},
	{"open-ports", []string{"open port", "port ", "exposed service", "unnecessary service"}, []string{"CWE-1327"}},
}

// KBSlug returns the anchor for a finding, or "" when no family matches.
// Titles and CWEs are matched case-insensitively.
func KBSlug(f Finding) string {
	haystack := strings.ToLower(strings.Join([]string{f.Title, f.Description, f.CWE, f.Source}, " "))
	cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
	for _, rule := range kbRules {
		for _, kw := range rule.keywords {
			if strings.Contains(haystack, kw) {
				return rule.slug
			}
		}
		for _, c := range rule.cwes {
			if cweMatches(cwe, c) {
				return rule.slug
			}
		}
	}
	return ""
}

// cweMatches reports whether cwe is exactly want or carries it with a
// separator suffix ("CWE-79: XSS"). A plain prefix test would let CWE-79 match
// CWE-798 (hardcoded credentials), sending the reader to the wrong page.
func cweMatches(cwe, want string) bool {
	if cwe == "" {
		return false
	}
	if cwe == want {
		return true
	}
	if !strings.HasPrefix(cwe, want) || len(cwe) == len(want) {
		return false
	}
	switch cwe[len(want)] {
	case ':', ' ', '-', '/', ',':
		return true
	}
	return false
}

// RemediationURL returns the deep link for a finding, or "" when nothing
// matches. The base is read at call time, so SIFT_KB_URL applies per process.
func RemediationURL(f Finding) string {
	slug := KBSlug(f)
	if slug == "" {
		return ""
	}
	return KBBaseURL() + "/#" + slug
}

// AttachRemediationURL fills f.RemediationURL when it is empty and a family
// matches. It never overwrites a value an issuer already set.
func (f *Finding) AttachRemediationURL() {
	if f == nil || strings.TrimSpace(f.RemediationURL) != "" {
		return
	}
	f.RemediationURL = RemediationURL(*f)
}
