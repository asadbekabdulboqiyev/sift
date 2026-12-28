package remediate

import "strings"

// FixSnippet returns a concise, copy-pasteable remediation snippet for a
// finding. It is intentionally short for terminal/SARIF output. Empty string
// means no known snippet.
func FixSnippet(parts ...string) string {
	text := strings.ToLower(strings.Join(parts, " \n "))
	switch {
	case containsAny(text, "strict-transport-security", "hsts"):
		return `Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
	case containsAny(text, "content-security-policy", "csp"):
		return `Add header: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
	case containsAny(text, "x-content-type-options"):
		return `Add header: X-Content-Type-Options: nosniff`
	case containsAny(text, "x-frame-options", "clickjack", "frame-ancestors"):
		return `Add header: X-Frame-Options: DENY (or use CSP frame-ancestors 'none')`
	case containsAny(text, "referrer-policy"):
		return `Add header: Referrer-Policy: no-referrer`
	case containsAny(text, "permissions-policy"):
		return `Add header: Permissions-Policy: geolocation=(), microphone=(), camera=()`
	case containsAny(text, "missing security header", "security header"):
		return `Set baseline headers: HSTS, Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Referrer-Policy: no-referrer`
	case containsAny(text, "tls", "ssl", "weak cipher", "old tls", "tls1.0", "tls1.1", "deprecated protocol"):
		return `TLS config: disable TLS1.0/1.1; allow TLS1.2+TLS1.3; prefer ECDHE+AEAD ciphers; enable HSTS on HTTPS endpoints`
	case containsAny(text, "verbose error", "stack trace", "debug", "internal server error details", "error leakage"):
		return `Return generic errors to clients (no stack traces/SQL details); log full error server-side with request ID`
	case containsAny(text, "rate limit", "too many requests", "bruteforce", "brute force", "missing rate limiting"):
		return `Rate limit sensitive endpoints (e.g. Nginx: limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s; limit_req zone=api burst=20 nodelay;) and return 429`
	case containsAny(text, "bola", "idor", "object level", "broken object", "ownership"):
		return `Enforce object ownership server-side: SELECT ... WHERE id=$1 AND owner_id=$auth_user_id; return 404/403 on mismatch (never trust client object IDs)`
	case containsAny(text, "jwt", "alg:none", "weak hmac", "token forg"):
		return `JWT: reject alg "none"; pin expected alg (RS256/ES256); validate iss/aud/exp/nbf; rotate weak secrets (>=256-bit)`
	case containsAny(text, "sqli", "sql injection"):
		return `Use parameterized queries only (e.g. db.QueryContext(ctx, "SELECT * FROM users WHERE id=$1", id)); never concatenate user input into SQL`
	case containsAny(text, "xss", "cross-site scripting"):
		return `Encode output by context and set CSP (script-src 'self'); avoid unsafe HTML sinks (innerHTML) with untrusted input`
	case containsAny(text, "xxe", "xml external"):
		return `Disable external entities/DTD in XML parser (Go: decoder.Strict=false + avoid custom entity resolvers; Java: setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true))`
	case containsAny(text, "ssrf"):
		return `Validate outbound URLs against allowlist; block private/link-local/metadata IP ranges; resolve DNS and re-check IP before request`
	}
	// Fallback to concise playbook summary.
	return Summary(strings.Join(parts, " "))
}
