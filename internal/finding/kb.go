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
const DefaultKBBaseURL = "https://sift-kb.netlify.app"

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
	{"exposed-env-git", []string{".env", ".git", "exposed secret", "source disclosure", "backup file", "sensitive file"}, []string{"CWE-538", "CWE-200"}},
	{"sql-injection", []string{"sql injection", "sqli", "sql"}, []string{"CWE-89"}},
	{"jwt", []string{"jwt", "json web token", "alg:none", "bearer token"}, []string{"CWE-347", "CWE-345"}},
	{"missing-csp", []string{"content-security-policy", "content security policy", "csp"}, []string{"CWE-693", "CWE-1021"}},
	{"clickjacking", []string{"clickjacking", "x-frame-options", "frame-ancestors"}, []string{"CWE-1021"}},
	{"missing-hsts", []string{"strict-transport-security", "hsts", "transport security"}, []string{"CWE-319"}},
	{"cors", []string{"cors", "cross-origin", "access-control-allow-origin"}, []string{"CWE-942"}},
	{"weak-tls", []string{"tls", "ssl", "cipher", "certificate expired", "weak protocol", "self-signed"}, []string{"CWE-327", "CWE-326", "CWE-295"}},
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
			if cwe != "" && strings.Contains(cwe, c) {
				return rule.slug
			}
		}
	}
	return ""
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
