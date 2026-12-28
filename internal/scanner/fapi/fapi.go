// Package fapi audits Financial-Grade API (FAPI) and JWT security: the JWT
// attack suite (alg:none acceptance, kid injection, jku/x5u key spoofing,
// expired-token acceptance, weak HMAC secrets) and the OAuth2 controls FAPI
// requires (PKCE with S256, DPoP / Idempotency-Key on mutations).
//
// # Safety
//
// Offline analysis (AuditToken) never touches the network. Live probes reuse a
// caller-supplied token and only send forged variants of it to a caller-chosen
// protected URL; the mutation endpoint is only probed with OPTIONS unless the
// caller passes an explicit body. No probe mutates business state on its own.
package fapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Finding is one confirmed weakness.
type Finding struct {
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	CWE         string `json:"cwe,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Report is the outcome of a live scan.
type Report struct {
	Probes     int       `json:"probes"`
	Findings   []Finding `json:"findings,omitempty"`
	Notes      []string  `json:"notes,omitempty"`
	WeakSecret string    `json:"weak_secret,omitempty"`
}

// Has reports whether a finding kind was confirmed.
func (r *Report) Has(kind string) bool {
	for _, f := range r.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// Config controls the live FAPI scan. Every field except Client is optional:
// an empty endpoint skips its probe.
type Config struct {
	Client  *http.Client
	Timeout time.Duration
	Headers map[string]string

	// Token is the JWT under audit.
	Token string
	// ProtectedURL is an endpoint that requires Token; forged variants are
	// sent there to see whether the server verifies them.
	ProtectedURL string
	// AuthorizationEndpoint is the OAuth2 authorize URL (PKCE checks).
	AuthorizationEndpoint string
	// MutationEndpoint is a financial mutation URL (DPoP / Idempotency-Key
	// advertisement check).
	MutationEndpoint string
	// RedirectURI and ClientID shape the authorize request.
	RedirectURI string
	ClientID    string
	// ProbeMutationBody, when non-empty, sends one POST without DPoP and
	// Idempotency-Key to MutationEndpoint. It is empty by default: the check
	// is opt-in because it touches a mutation endpoint.
	ProbeMutationBody []byte
}

// WeakSecrets is the built-in HMAC dictionary. It is small and honest: a
// match is a critical finding, a miss proves nothing.
var WeakSecrets = []string{
	"secret", "password", "changeme", "jwt", "sift", "123456", "12345678",
	"your-256-bit-secret", "supersecret", "secretkey", "test", "admin",
	"keyboard cat", "qwerty", "letmein", "bank", "banking",
}

// b64 is the JWT base64url alphabet without padding.
var b64 = base64.RawURLEncoding

// splitJWT returns the three segments of a JWT, or ok=false.
func splitJWT(token string) (header, payload, sig string, ok bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// decodeJSON decodes one base64url segment into a map.
func decodeJSON(seg string) (map[string]any, error) {
	raw, err := b64.DecodeString(seg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// encodeJSON encodes a map as a base64url segment.
func encodeJSON(m map[string]any) string {
	raw, _ := json.Marshal(m)
	return b64.EncodeToString(raw)
}

// hmacSHA256 is the HS256 signature over signing input.
func hmacSHA256(input, secret string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(input))
	return m.Sum(nil)
}

// weakSecret returns the first dictionary secret that signs the token.
func weakSecret(token string) string {
	h, p, sig, ok := splitJWT(token)
	if !ok || sig == "" {
		return ""
	}
	header, err := decodeJSON(h)
	if err != nil {
		return ""
	}
	alg, _ := header["alg"].(string)
	if !strings.HasPrefix(alg, "HS") {
		return ""
	}
	got, err := b64.DecodeString(sig)
	if err != nil {
		return ""
	}
	for _, secret := range WeakSecrets {
		if hmac.Equal(got, hmacSHA256(h+"."+p, secret)) {
			return secret
		}
	}
	return ""
}

// AuditToken inspects a JWT offline and returns findings about the token
// itself (not about a server's acceptance of it).
func AuditToken(token string) []Finding {
	h, _, _, ok := splitJWT(token)
	if !ok {
		return []Finding{{Kind: "malformed-jwt", Severity: "low", Title: "Not a three-part JWT", Evidence: "the token does not have header.payload.signature shape"}}
	}
	header, err := decodeJSON(h)
	if err != nil {
		return []Finding{{Kind: "malformed-jwt", Severity: "low", Title: "JWT header is not decodable JSON", Evidence: err.Error()}}
	}
	var out []Finding
	alg, _ := header["alg"].(string)
	switch {
	case strings.EqualFold(alg, "none"):
		out = append(out, Finding{Kind: "alg-none", Severity: "high", Title: "The token is unsigned (alg:none)", Evidence: "a token with alg:none carries no integrity proof; a verifier that accepts it accepts any payload", CWE: "CWE-347", Remediation: "reject alg:none and pin the accepted algorithms on the verifier"})
	case strings.HasPrefix(alg, "HS"):
		out = append(out, Finding{Kind: "alg-hs", Severity: "medium", Title: "Symmetric HMAC algorithm (" + alg + ")", Evidence: "HS* tokens share one secret between issuer and verifier; a leaked secret forges any token", CWE: "CWE-327", Remediation: "prefer EdDSA/RS256 with an asymmetric key and reject HS* unless explicitly required"})
	}
	if _, ok := header["typ"]; !ok {
		out = append(out, Finding{Kind: "no-typ", Severity: "low", Title: "Missing typ header", Evidence: "the JOSE header has no typ"})
	}
	kid, hasKid := header["kid"].(string)
	if hasKid {
		low := strings.ToLower(kid)
		if strings.Contains(kid, "..") || strings.ContainsAny(kid, `/'\"`) || strings.Contains(low, " or ") || strings.Contains(kid, "--") {
			out = append(out, Finding{Kind: "kid-injection-vector", Severity: "high", Title: "kid carries path/SQL metacharacters", Evidence: fmt.Sprintf("kid=%q: if the server uses it to select a key file or a query, it is injectable", kid), CWE: "CWE-74", Remediation: "resolve kid only against a fixed map of known key ids; never concatenate it into a path or query"})
		}
	}
	for _, k := range []string{"jku", "x5u"} {
		if v, ok := header[k].(string); ok && strings.TrimSpace(v) != "" {
			out = append(out, Finding{Kind: "external-key-reference", Severity: "high", Title: k + " points at an external key", Evidence: fmt.Sprintf("%s=%q: if the verifier fetches it, the attacker signs with their own key", k, v), CWE: "CWE-347", Remediation: "ignore jku/x5u unless the host is on a strict allowlist; verify the embedded key against the pinned issuer"})
		}
	}
	if _, p, _, ok := splitJWT(token); ok {
		if payload, err := decodeJSON(p); err == nil {
			exp, hasExp := payload["exp"].(float64)
			switch {
			case !hasExp:
				out = append(out, Finding{Kind: "missing-exp", Severity: "low", Title: "The token has no exp claim", Evidence: "a token without exp never expires", CWE: "CWE-613", Remediation: "issue short-lived tokens with exp and validate it"})
			case int64(exp) < time.Now().Unix():
				out = append(out, Finding{Kind: "expired-token", Severity: "medium", Title: "The token is expired", Evidence: fmt.Sprintf("exp=%d is in the past", int64(exp)), CWE: "CWE-613", Remediation: "reject expired tokens"})
			}
		}
	}
	if secret := weakSecret(token); secret != "" {
		out = append(out, Finding{Kind: "weak-hmac-secret", Severity: "critical", Title: "The HMAC secret is in a common dictionary", Evidence: fmt.Sprintf("HS* signature verified with secret %q", secret), CWE: "CWE-521", Remediation: "rotate to a high-entropy secret (>= 256 bits) or an asymmetric key"})
	}
	return out
}

// forgeNone returns the token with its header replaced by alg:none and an
// empty signature.
func forgeNone(token string) string {
	h, p, _, ok := splitJWT(token)
	if !ok {
		return ""
	}
	header, err := decodeJSON(h)
	if err != nil {
		header = map[string]any{}
	}
	header["alg"] = "none"
	delete(header, "kid")
	delete(header, "jku")
	delete(header, "x5u")
	return encodeJSON(header) + "." + p + "."
}

// forgeHeader rewrites header fields and keeps the original signature: the
// server must reject it if it verifies signatures at all.
func forgeHeader(token string, set map[string]any) string {
	h, p, sig, ok := splitJWT(token)
	if !ok {
		return ""
	}
	header, err := decodeJSON(h)
	if err != nil {
		header = map[string]any{}
	}
	for k, v := range set {
		if v == nil {
			delete(header, k)
		} else {
			header[k] = v
		}
	}
	return encodeJSON(header) + "." + p + "." + sig
}

// resign returns an HS256 token with a modified payload, signed with secret.
func resign(token, secret string, modify func(map[string]any)) string {
	h, p, _, ok := splitJWT(token)
	if !ok {
		return ""
	}
	header, err := decodeJSON(h)
	if err != nil {
		header = map[string]any{"alg": "HS256", "typ": "JWT"}
	}
	header["alg"] = "HS256"
	payload, err := decodeJSON(p)
	if err != nil {
		payload = map[string]any{}
	}
	if modify != nil {
		modify(payload)
	}
	hp := encodeJSON(header) + "." + encodeJSON(payload)
	return hp + "." + b64.EncodeToString(hmacSHA256(hp, secret))
}

// Scan runs the live suite. It never returns an error for a server that
// refuses a probe; only transport/context failures are errors.
func Scan(ctx context.Context, cfg Config) (*Report, error) {
	client := cfg.Client
	if client == nil {
		to := cfg.Timeout
		if to <= 0 {
			to = 10 * time.Second
		}
		client = &http.Client{Timeout: to}
	}
	s := &live{client: client, headers: cfg.Headers}
	rep := &Report{}
	token := strings.TrimSpace(cfg.Token)

	// Offline token audit first.
	if token != "" {
		rep.Findings = append(rep.Findings, AuditToken(token)...)
		rep.WeakSecret = weakSecret(token)
	}

	// Forged-token acceptance against a protected endpoint. A forged token is
	// only reported as accepted when the response actually carries resource
	// data: 2xx alone can be a login page, an error rendered with 200, or an
	// endpoint that never required auth in the first place.
	if token != "" && strings.TrimSpace(cfg.ProtectedURL) != "" {
		baseStatus, baseBody, err := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, token, nil)
		if err != nil {
			return nil, err
		}
		rep.Probes++
		if baseStatus < 200 || baseStatus >= 300 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("the protected URL answered HTTP %d to the genuine token: forged-token probes would be inconclusive", baseStatus))
		} else if !meaningfulBody(baseBody) {
			rep.Notes = append(rep.Notes, fmt.Sprintf("the protected URL answered HTTP %d with an empty body to the genuine token: forged-token probes would be inconclusive", baseStatus))
		} else if anonStatus, anonBody, aerr := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, "", nil); aerr != nil {
			return nil, aerr
		} else if acceptedAsResource(anonStatus, anonBody, nil) {
			rep.Probes++
			rep.Notes = append(rep.Notes, fmt.Sprintf("the protected URL answered HTTP %d to an unauthenticated caller with a body: it is not protected, so forged-token acceptance would be inconclusive", anonStatus))
		} else {
			rep.Probes++
			type probe struct {
				kind, title, cwe, remediation string
				tok                           string
			}
			probes := []probe{
				{"alg-none-accepted", "The server accepts an unsigned alg:none token", "CWE-347", "pin the accepted algorithm and verify the signature before trusting any claim", forgeNone(token)},
				{"kid-traversal-accepted", "The server accepts a token whose kid is a path traversal", "CWE-22", "resolve kid against a fixed key map, never a filesystem path", forgeHeader(token, map[string]any{"kid": "../../../../dev/null"})},
				{"kid-sqli-accepted", "The server accepts a token whose kid is a SQL injection", "CWE-89", "resolve kid against a fixed key map, never a SQL query", forgeHeader(token, map[string]any{"kid": "' OR '1'='1"})},
			}
			for _, pr := range probes {
				if pr.tok == "" {
					continue
				}
				st, body, err := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, pr.tok, nil)
				if err != nil {
					return nil, err
				}
				rep.Probes++
				if acceptedAsResource(st, body, anonBody) {
					rep.Findings = append(rep.Findings, Finding{Kind: pr.kind, Severity: "critical", Title: pr.title, Evidence: fmt.Sprintf("HTTP %d from %s with a %d-byte resource body", st, cfg.ProtectedURL, len(bytes.TrimSpace(body))), CWE: pr.cwe, Remediation: pr.remediation})
				} else if st >= 500 {
					rep.Notes = append(rep.Notes, fmt.Sprintf("%s: server error HTTP %d (the forged token reached a broken verification path)", pr.kind, st))
				}
			}
			// jku spoofing: point at an unroutable local port. A server that
			// tries to fetch it errors; one that ignores jku rejects the token.
			jkuTok := forgeHeader(token, map[string]any{"jku": "http://127.0.0.1:1/jwks.json"})
			if st, body, err := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, jkuTok, nil); err == nil {
				rep.Probes++
				if st >= 500 && mentionsKeyFetch(body) {
					rep.Findings = append(rep.Findings, Finding{Kind: "jku-fetched", Severity: "high", Title: "The server fetches jku from an attacker URL", Evidence: fmt.Sprintf("HTTP %d after jku pointed at 127.0.0.1:1: the verifier tried to fetch it (%s)", st, excerpt(body)), CWE: "CWE-918", Remediation: "ignore jku/x5u or allowlist the host; use a pinned JWKS"})
				}
			}
			if rep.WeakSecret != "" {
				expiredTok := resign(token, rep.WeakSecret, func(p map[string]any) { p["exp"] = time.Now().Add(-time.Hour).Unix() })
				if st, body, err := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, expiredTok, nil); err == nil {
					rep.Probes++
					if acceptedAsResource(st, body, anonBody) {
						rep.Findings = append(rep.Findings, Finding{Kind: "expired-accepted", Severity: "high", Title: "An expired token is accepted", Evidence: fmt.Sprintf("HTTP %d with exp one hour in the past (re-signed with the recovered weak secret)", st), CWE: "CWE-613", Remediation: "validate exp/nbf with a small clock skew and reject expired tokens"})
					}
				}
				adminTok := resign(token, rep.WeakSecret, func(p map[string]any) { p["sub"] = "admin"; p["role"] = "admin"; p["isAdmin"] = true })
				if st, body, err := s.probe(ctx, http.MethodGet, cfg.ProtectedURL, adminTok, nil); err == nil {
					rep.Probes++
					if acceptedAsResource(st, body, anonBody) {
						rep.Findings = append(rep.Findings, Finding{Kind: "weak-secret-forgery", Severity: "critical", Title: "Any identity can be forged with the weak HMAC secret", Evidence: fmt.Sprintf("HTTP %d for a re-signed token claiming sub=admin, role=admin", st), CWE: "CWE-521", Remediation: "rotate to a 256-bit secret or an asymmetric key"})
					}
				}
			}
		}
	}

	// PKCE enforcement on the authorization endpoint.
	if ep := strings.TrimSpace(cfg.AuthorizationEndpoint); ep != "" {
		redirect := cfg.RedirectURI
		if redirect == "" {
			redirect = "https://app.example/callback"
		}
		clientID := cfg.ClientID
		if clientID == "" {
			clientID = "sift-audit"
		}
		build := func(extra url.Values) string {
			u, err := url.Parse(ep)
			if err != nil {
				return ""
			}
			q := u.Query()
			q.Set("response_type", "code")
			q.Set("client_id", clientID)
			q.Set("redirect_uri", redirect)
			q.Set("scope", "openid")
			for k, vs := range extra {
				for _, v := range vs {
					q.Set(k, v)
				}
			}
			u.RawQuery = q.Encode()
			return u.String()
		}
		// Baseline with a proper S256 challenge (a fixed, valid verifier
		// challenge: the endpoint only has to accept the shape).
		base := build(url.Values{"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}})
		if st, loc, err := s.redirect(ctx, base); err == nil {
			rep.Probes++
			_ = st
			if oauthError(loc) == "" {
				// Baseline accepted: now without a challenge.
				noPKCE := build(nil)
				if _, loc2, err := s.redirect(ctx, noPKCE); err == nil {
					rep.Probes++
					if oauthError(loc2) == "" {
						rep.Findings = append(rep.Findings, Finding{Kind: "pkce-not-enforced", Severity: "high", Title: "The authorization endpoint accepts requests without PKCE", Evidence: "no code_challenge was sent and the request was not rejected with invalid_request", CWE: "CWE-287", Remediation: "require code_challenge with code_challenge_method=S256 for public and confidential clients"})
					}
				}
				plain := build(url.Values{"code_challenge": {"plainchallenge"}, "code_challenge_method": {"plain"}})
				if _, loc3, err := s.redirect(ctx, plain); err == nil {
					rep.Probes++
					if oauthError(loc3) == "" {
						rep.Findings = append(rep.Findings, Finding{Kind: "pkce-plain-allowed", Severity: "medium", Title: "The authorization endpoint accepts code_challenge_method=plain", Evidence: "FAPI requires S256", CWE: "CWE-287", Remediation: "reject plain and require S256"})
					}
				}
			} else {
				rep.Notes = append(rep.Notes, "the authorization endpoint rejected the baseline request: PKCE checks skipped")
			}
		}
	}

	// DPoP / Idempotency-Key advertisement on the mutation endpoint.
	if me := strings.TrimSpace(cfg.MutationEndpoint); me != "" {
		allow, err := s.options(ctx, me)
		if err != nil {
			return nil, err
		}
		rep.Probes++
		low := strings.ToLower(allow)
		hasDPoP := strings.Contains(low, "dpop")
		hasIdem := strings.Contains(low, "idempotency-key")
		if !hasDPoP && !hasIdem {
			rep.Findings = append(rep.Findings, Finding{Kind: "dpop-not-advertised", Severity: "low", Title: "The mutation endpoint advertises neither DPoP nor Idempotency-Key", Evidence: "OPTIONS " + me + " allow-headers=" + strings.TrimSpace(allow), CWE: "CWE-345", Remediation: "require DPoP (RFC 9449) on financial mutations and honour Idempotency-Key for retries"})
		}
		if len(cfg.ProbeMutationBody) > 0 {
			st, _, err := s.probe(ctx, http.MethodPost, me, token, cfg.ProbeMutationBody)
			if err != nil {
				return nil, err
			}
			rep.Probes++
			if st < 400 {
				rep.Notes = append(rep.Notes, fmt.Sprintf("the opt-in mutation probe answered HTTP %d without DPoP/Idempotency-Key - review manually", st))
			}
		}
	}
	return rep, nil
}

// oauthError extracts an OAuth error code from a redirect location or body.
func oauthError(s string) string {
	low := strings.ToLower(s)
	i := strings.Index(low, "error=")
	if i < 0 {
		return ""
	}
	rest := s[i+len("error="):]
	if j := strings.IndexAny(rest, "&\" "); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		return ""
	}
	return rest
}

type live struct {
	client  *http.Client
	headers map[string]string
}

// maxProbeBody bounds how much of a probe response is kept: enough to judge
// whether resource data came back, never the whole resource.
const maxProbeBody = 64 << 10

// probe sends one request with an optional bearer token and body, and returns
// the status plus a bounded body.
func (l *live) probe(ctx context.Context, method, endpoint, token string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range l.headers {
		req.Header.Set(k, v)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("fapi: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err != nil {
		return 0, nil, fmt.Errorf("fapi: read response: %w", err)
	}
	return resp.StatusCode, raw, nil
}

// meaningfulBody reports whether a response carries actual content: non-empty,
// not JSON null, not an empty object/array.
func meaningfulBody(body []byte) bool {
	t := bytes.TrimSpace(body)
	if len(t) == 0 {
		return false
	}
	switch string(t) {
	case "null", "{}", "[]", `""`:
		return false
	}
	return true
}

// looksLikeAuthError reports whether a response is an authentication or
// authorization refusal, whatever the status code.
func looksLikeAuthError(status int, body []byte) bool {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return true
	}
	low := strings.ToLower(string(body))
	for _, m := range []string{"unauthorized", "unauthenticated", "forbidden", "access denied", "invalid token", "token expired", "login required", "not authorized", "permission denied", "missing token", "invalid signature"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// acceptedAsResource is the forged-token acceptance rule: the server answered
// 2xx with a real resource body, did not answer with an auth error rendered as
// 200, and did not return the same body an unauthenticated caller gets. HTTP
// status alone is never enough.
func acceptedAsResource(status int, body, anonBody []byte) bool {
	if status < 200 || status >= 300 {
		return false
	}
	if looksLikeAuthError(status, body) || !meaningfulBody(body) {
		return false
	}
	if anon := bytes.TrimSpace(anonBody); len(anon) > 0 && bytes.Equal(bytes.TrimSpace(body), anon) {
		return false
	}
	return true
}

// mentionsKeyFetch reports whether an error body names a key/JWKS fetch: a
// generic 500 is not evidence that jku was dereferenced.
func mentionsKeyFetch(body []byte) bool {
	low := strings.ToLower(string(body))
	for _, m := range []string{"jku", "jwks", "key", "fetch", "dial", "refused", "x5u"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// excerpt is a bounded single-line form of a response body for evidence.
func excerpt(body []byte) string {
	s := strings.Join(strings.Fields(string(body)), " ")
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

// redirect follows no redirects (the Location is the OAuth2 answer) and
// returns the status and the Location header.
func (l *live) redirect(ctx context.Context, endpoint string) (int, string, error) {
	client := *l.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, "", err
	}
	for k, v := range l.headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("fapi: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, resp.Header.Get("Location") + " " + string(body), nil
}

// options returns the Allow / Access-Control-Allow-Headers advertisement.
func (l *live) options(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, endpoint, nil)
	if err != nil {
		return "", err
	}
	for k, v := range l.headers {
		req.Header.Set(k, v)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fapi: request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	var parts []string
	for _, h := range []string{"Allow", "Access-Control-Allow-Headers", "Access-Control-Allow-Methods"} {
		if v := resp.Header.Get(h); v != "" {
			parts = append(parts, h+": "+v)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "; "), nil
}
