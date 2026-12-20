package remediate

func playbookDLP() Playbook {
	return Playbook{
		Category: CategoryDLP,
		Title:    "PAN / PINFL / Cardholder Data Leak (DLP)",
		Summary:  "mask or tokenize PAN/PII at the source, never log or echo secrets, and enforce response-body DLP at the gateway as a safety net",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: response DLP redaction and block on leak", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
dlp:
  enabled: true
  on_detect: redact_and_alert   # or: block
  patterns:
    - name: pan
      kind: luhn_pan
      brands: [visa, mastercard, uzcard, humo]
    - name: pinfl
      kind: uz_pinfl
    - name: iban
      kind: iban
    - name: cvv
      kind: cvv
  mask: "****REDACTED****"
  max_scan_bytes: 1048576
  skip_content_types: ["image/*", "video/*", "application/octet-stream"]
audit:
  enabled: true
  path: /var/log/sift/shield-audit.jsonl`},
			{Lang: LangNginx, Title: "Nginx: block obvious PAN/PII exfiltration patterns in responses (Lua/body filter)", Code: `# Requires lua-nginx-module. Body filter masks PAN-like 13-19 digit runs.
location /api/ {
    proxy_pass https://api_upstream;
    header_filter_by_lua_block { ngx.header.content_length = nil }
    body_filter_by_lua_block {
        local chunk = ngx.arg[1]
        if not chunk or chunk == "" then return end
        -- Mask long digit runs (PAN candidates) before they leave the edge.
        chunk = ngx.re.gsub(chunk, [[\b(\d{6})\d{3,9}(\d{4})\b]], "$1********$2", "jo")
        -- Mask PINFL-like 14 digit identifiers.
        chunk = ngx.re.gsub(chunk, [[\b(\d{2})\d{10}(\d{2})\b]], "$1**********$2", "jo")
        ngx.arg[1] = chunk
    }
    proxy_hide_header X-Debug-Token;
}`},
			{Lang: LangEnvoy, Title: "Envoy: response scrubbing via Lua filter (defense in depth)", Code: `http_filters:
- name: envoy.filters.http.lua
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
    inline_code: |
      function envoy_on_response(response_handle)
        local ct = response_handle:headers():get("content-type") or ""
        if not string.find(ct, "json", 1, true) then return end
        local body = response_handle:body()
        if body == nil then return end
        local b = body:getBytes(0, body:length())
        -- Replace obvious PAN-like digit runs; real deployments use a DLP service.
        b = string.gsub(b, "(%d%d%d%d%d%d)%d%d%d%d%d+(%d%d%d%d)", "%1********%2")
        response_handle:body():setBytes(b)
      end
- name: envoy.filters.http.router
  typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: mask PAN/PII before logging or returning", Code: `package dlp

import (
	"regexp"
	"strings"
)

var panRe = regexp.MustCompile(` + "`" + `\b([0-9]{6})[0-9]{3,9}([0-9]{4})\b` + "`" + `)

func MaskPAN(s string) string {
	return panRe.ReplaceAllStringFunc(s, func(m string) string {
		d := digitsOnly(m)
		if len(d) < 13 || len(d) > 19 || !luhn(d) { return m }
		return d[:6] + strings.Repeat("*", len(d)-10) + d[len(d)-4:]
	})
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' { b.WriteByte(s[i]) }
	}
	return b.String()
}

func luhn(d string) bool {
	sum, dbl := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i]-'0')
		if dbl { n *= 2; if n > 9 { n -= 9 } }
		sum += n; dbl = !dbl
	}
	return sum%10 == 0
}

// Never log raw card data.
func SafeLogValue(v string) string { return MaskPAN(v) }`},
			{Lang: LangJava, Title: "Java: mask PAN before serialization/logging", Code: `public final class PanMasker {
    private static final Pattern PAN = Pattern.compile("\\b(\\d{6})(\\d{3,9})(\\d{4})\\b");

    private PanMasker() {}

    public static String mask(String input) {
        if (input == null) return null;
        Matcher m = PAN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String digits = m.group(1) + m.group(2) + m.group(3);
            if (!luhn(digits)) continue;
            String masked = m.group(1) + "*".repeat(Math.max(0, digits.length() - 10)) + m.group(3);
            m.appendReplacement(sb, Matcher.quoteReplacement(masked));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean luhn(String d) {
        int sum = 0; boolean dbl = false;
        for (int i = d.length() - 1; i >= 0; i--) {
            int n = d.charAt(i) - '0';
            if (dbl) { n *= 2; if (n > 9) n -= 9; }
            sum += n; dbl = !dbl;
        }
        return sum % 10 == 0;
    }
}`},
			{Lang: LangNode, Title: "Node.js: mask PAN/PII before response and logs", Code: `function luhn(digits) {
  let sum = 0, dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (dbl) { n *= 2; if (n > 9) n -= 9; }
    sum += n; dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function maskPan(text) {
  return String(text).replace(/\b(\d{6})(\d{3,9})(\d{4})\b/g, (m, a, mid, b) => {
    const digits = a + mid + b;
    if (digits.length < 13 || digits.length > 19 || !luhn(digits)) return m;
    return a + "*".repeat(digits.length - 10) + b;
  });
}

// Express response guard
app.use((req, res, next) => {
  const origJson = res.json.bind(res);
  res.json = (body) => origJson(JSON.parse(maskPan(JSON.stringify(body))));
  next();
});`},
			{Lang: LangPython, Title: "Python (FastAPI): mask PAN/PII in responses", Code: `import re

PAN_RE = re.compile(r"\b(\d{6})(\d{3,9})(\d{4})\b")

def luhn(digits: str) -> bool:
    total, dbl = 0, False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if n < 0 or n > 9:
            return False
        if dbl:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        dbl = not dbl
    return total % 10 == 0

def mask_pan(text: str) -> str:
    def repl(m: re.Match[str]) -> str:
        digits = m.group(1) + m.group(2) + m.group(3)
        if len(digits) < 13 or len(digits) > 19 or not luhn(digits):
            return m.group(0)
        return m.group(1) + ("*" * (len(digits) - 10)) + m.group(3)
    return PAN_RE.sub(repl, text)

# Never log raw values: logger.info("card=%s", mask_pan(card_number))`},
		},
	}
}

func playbookJWT() Playbook {
	return Playbook{
		Category: CategoryJWT,
		Title:    "JWT / FAPI / OAuth Token Validation Failures",
		Summary:  "verify signature, issuer, audience, exp/nbf, and key source; reject alg:none and unexpected alg/kid/jku/x5u; enforce PKCE S256 and DPoP/Idempotency-Key for mutations",
		Virtual: []Artifact{
			{Lang: LangShield, Title: "Sift Shield policy: block unsigned/forged JWT shapes at the edge", Code: `# shield.policy.yaml
mode: inline
upstream: ${UPSTREAM_URL}
policies:
  - name: jwt-shape-gate
    match: { path_prefix: "/api/" }
    deny_when:
      - header_regex: { name: Authorization, pattern: "(?i)^Bearer\\s+eyJ[A-Za-z0-9_-]*\\.eyJ[A-Za-z0-9_-]*\\.?$" } # missing/empty signature
      - jwt_alg_in: ["none", "None", "NONE"]
      - jwt_header_present: ["jku", "x5u", "crit"]
    action: block
    status: 401
  - name: require-auth
    match: { path_prefix: "/api/" }
    require:
      - header: Authorization
        pattern: "^Bearer [A-Za-z0-9._-]+$"
    action: block
    status: 401`},
			{Lang: LangNginx, Title: "Nginx: require bearer token presence and block alg:none tokens", Code: `location /api/ {
    if ($http_authorization = "") { return 401; }
    # Block unsigned JWTs (empty signature segment) as a cheap edge guard.
    if ($http_authorization ~* "^Bearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.\s*$") { return 401; }
    # Block obvious alg:none header (eyJhbGciOiJub25lIn0 is {"alg":"none"} base64url).
    if ($http_authorization ~* "eyJhbGciOiJub25lI") { return 401; }
    proxy_pass https://api_upstream;
    proxy_set_header Authorization $http_authorization;
    proxy_set_header Host $host;
}`},
			{Lang: LangEnvoy, Title: "Envoy: jwt_authn with explicit issuer/JWKS and audience", Code: `http_filters:
- name: envoy.filters.http.jwt_authn
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
    providers:
      bank:
        issuer: "https://auth.example.com"
        audiences: ["api.example.com"]
        remote_jwks:
          http_uri: { uri: "https://auth.example.com/.well-known/jwks.json", cluster: jwks, timeout: 2s }
          cache_duration: { seconds: 300 }
        from_headers: [{ name: Authorization, value_prefix: "Bearer " }]
        forward: false
    rules:
    - match: { prefix: "/api/" }
      requires: { provider_name: bank }
- name: envoy.filters.http.router
  typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }`},
		},
		Code: []Artifact{
			{Lang: LangGo, Title: "Go: strict JWT validation (alg allow-list, iss/aud/exp)", Code: `package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Scope string ` + "`json:\"scope\"`" + `
	jwt.RegisteredClaims
}

func Authenticate(next http.Handler) http.Handler {
	secret := []byte(os.Getenv("JWT_HMAC_SECRET")) // HS256 example; prefer RS/ES with JWKS in prod.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") { http.Error(w, "unauthorized", 401); return }
		tokStr := strings.TrimPrefix(h, "Bearer ")
		claims := &Claims{}
		tok, err := jwt.ParseWithClaims(tokStr, claims, func(t *jwt.Token) (any, error) {
			if t.Method != jwt.SigningMethodHS256 { // explicit allow-list
				return nil, errors.New("unexpected alg")
			}
			return secret, nil
		},
			jwt.WithIssuer("https://auth.example.com"),
			jwt.WithAudience("api.example.com"),
			jwt.WithLeeway(30*time.Second),
			jwt.WithValidMethods([]string{"HS256"}),
		)
		if err != nil || !tok.Valid { http.Error(w, "unauthorized", 401); return }
		_ = claims
		next.ServeHTTP(w, r)
	})
}`},
			{Lang: LangJava, Title: "Java (Spring Security): JWT decoder with issuer/audience validation", Code: `@Bean
SecurityFilterChain api(HttpSecurity http, JwtDecoder decoder) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/**").authenticated()
                                     .anyRequest().denyAll());
    http.oauth2ResourceServer(o -> o.jwt(j -> j.decoder(decoder)));
    http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
}

@Bean
JwtDecoder jwtDecoder(@Value("${auth.issuer}") String issuer,
                      @Value("${auth.audience}") String audience,
                      @Value("${auth.jwks-uri}") String jwksUri) {
    NimbusJwtDecoder decoder = NimbusJwtDecoders.withJwkSetUri(jwksUri).build();
    OAuth2TokenValidator<Jwt> withIssuer = JwtValidators.createDefaultWithIssuer(issuer);
    OAuth2TokenValidator<Jwt> withAudience = new JwtClaimValidator<List<String>>(JwtClaimNames.AUD,
        aud -> aud != null && aud.contains(audience));
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(withIssuer, withAudience));
    return decoder; // rejects alg not in JWKS / none / bad sig / exp / iss / aud
}`},
			{Lang: LangNode, Title: "Node.js: verify JWT with explicit algorithms and claims", Code: `import jwt from "jsonwebtoken";
import jwksClient from "jwks-rsa";

const jwks = jwksClient({ jwksUri: process.env.JWKS_URI, cache: true, timeout: 2000 });
function getKey(header, cb) {
  if (header.alg !== "RS256") return cb(new Error("unexpected alg"));
  jwks.getSigningKey(header.kid, (err, key) => cb(err, key && key.getPublicKey()));
}

export function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) return res.status(401).json({ error: "unauthorized" });
  const token = h.slice(7);
  jwt.verify(token, getKey, {
    algorithms: ["RS256"],            // explicit allow-list
    issuer: "https://auth.example.com",
    audience: "api.example.com",
    clockTolerance: 30,
  }, (err, payload) => {
    if (err) return res.status(401).json({ error: "unauthorized" });
    req.auth = payload;
    next();
  });
}`},
			{Lang: LangPython, Title: "Python (FastAPI): PyJWT strict verification", Code: `import os
import jwt
from fastapi import Depends, Header, HTTPException

JWKS_URL = os.environ["JWKS_URL"]
ISSUER = "https://auth.example.com"
AUDIENCE = "api.example.com"
_jwks = jwt.PyJWKClient(JWKS_URL)

def require_auth(authorization: str = Header(default="")) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="unauthorized")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        signing_key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],  # explicit allow-list; never trust token header alone
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["exp", "iss", "aud", "sub"]},
            leeway=30,
        )
    except Exception:
        raise HTTPException(status_code=401, detail="unauthorized")
    return claims`},
		},
	}
}
