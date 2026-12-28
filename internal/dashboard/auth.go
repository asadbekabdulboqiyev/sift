package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// --- Authentication / authorization middleware -------------------------------
//
// Sift open-core keeps a single-operator local control-plane gate:
// bearer token / hashed API key auth, optional mTLS CN allowlist,
// CSRF origin allowlist for state-changing methods, and per-IP rate limiting.
// Multi-user RBAC, OIDC/SSO, and enterprise governance are exclusive to
// AEGIS-CORE Enterprise.

const (
	authJanitorInterval = time.Minute
	authBucketTTL       = 10 * time.Minute
	defaultAuthRPS      = 20.0
	defaultAuthBurst    = 40
)

type AuthConfig struct {
	BearerTokens   []string
	APIKeyHashes   []string
	AllowedMTLSCNs []string
	AllowedOrigins []string
	RateLimitRPS   float64
	RateLimitBurst int
	TrustProxy     bool
}

type Auth struct {
	cfg AuthConfig

	rateEnabled bool
	rps         float64
	burst       int

	mu      sync.Mutex
	buckets map[string]*tokenBucket

	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

type tokenBucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

func NewAuth(cfg AuthConfig) *Auth {
	normalized := cfg
	normalized.BearerTokens = compactStrings(cfg.BearerTokens)
	normalized.APIKeyHashes = lowerAll(compactStrings(cfg.APIKeyHashes))
	normalized.AllowedMTLSCNs = compactStrings(cfg.AllowedMTLSCNs)
	normalized.AllowedOrigins = normalizeOrigins(cfg.AllowedOrigins)

	a := &Auth{
		cfg:     normalized,
		buckets: make(map[string]*tokenBucket),
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
	a.rateEnabled = true
	a.rps = cfg.RateLimitRPS
	if a.rps <= 0 {
		a.rps = defaultAuthRPS
	}
	a.burst = cfg.RateLimitBurst
	if a.burst <= 0 {
		a.burst = defaultAuthBurst
	}
	go a.janitor()
	return a
}

func (a *Auth) Close() {
	a.closeOnce.Do(func() {
		close(a.stopCh)
		<-a.doneCh
	})
}

func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.allowRequest(a.clientIP(r)) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		subject, ok := a.authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if !isSafeMethod(r.Method) && !a.originAllowed(r) {
			http.Error(w, "cross-origin request denied", http.StatusForbidden)
			return
		}
		ctx := WithPrincipal(r.Context(), subject)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type principalCtxKey struct{}

func WithPrincipal(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, subject)
}
func PrincipalFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(principalCtxKey{}).(string)
	return v, ok && v != ""
}

func (a *Auth) authenticate(r *http.Request) (string, bool) {
	if token, ok := bearerToken(r); ok {
		if a.matchBearer(token) {
			return "bearer:" + shortID(HashKey(token)), true
		}
		if a.matchAPIKey(token) {
			return "apikey:" + shortID(HashKey(token)), true
		}
	}
	if cn, ok := a.matchMTLS(r); ok {
		return "mtls:" + cn, true
	}
	return "", false
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (a *Auth) matchBearer(token string) bool {
	for _, want := range a.cfg.BearerTokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
			return true
		}
	}
	return false
}
func (a *Auth) matchAPIKey(token string) bool {
	sum := HashKey(token)
	for _, want := range a.cfg.APIKeyHashes {
		if subtle.ConstantTimeCompare([]byte(sum), []byte(want)) == 1 {
			return true
		}
	}
	return false
}
func (a *Auth) matchMTLS(r *http.Request) (string, bool) {
	if len(a.cfg.AllowedMTLSCNs) == 0 || r.TLS == nil {
		return "", false
	}
	for _, cert := range r.TLS.PeerCertificates {
		cn := strings.TrimSpace(cert.Subject.CommonName)
		if cn == "" {
			continue
		}
		for _, allowed := range a.cfg.AllowedMTLSCNs {
			if subtle.ConstantTimeCompare([]byte(cn), []byte(allowed)) == 1 {
				return cn, true
			}
		}
	}
	return "", false
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func (a *Auth) originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true // non-browser clients
	}
	if len(a.cfg.AllowedOrigins) == 0 {
		return sameOrigin(r)
	}
	for _, allowed := range a.cfg.AllowedOrigins {
		if allowed == "*" || strings.EqualFold(allowed, origin) {
			return true
		}
		// allow bare host match
		if u, err := url.Parse(origin); err == nil && strings.EqualFold(allowed, u.Host) {
			return true
		}
	}
	return false
}

func (a *Auth) allowRequest(ip string) bool {
	if !a.rateEnabled {
		return true
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.buckets[ip]
	if b == nil {
		b = &tokenBucket{tokens: float64(a.burst), last: now, lastSeen: now}
		a.buckets[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * a.rps
		if b.tokens > float64(a.burst) {
			b.tokens = float64(a.burst)
		}
		b.last = now
	}
	b.lastSeen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
func (a *Auth) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.SplitN(xff, ",", 2)
			return strings.TrimSpace(parts[0])
		}
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			return xr
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
func (a *Auth) janitor() {
	ticker := time.NewTicker(authJanitorInterval)
	defer ticker.Stop()
	defer close(a.doneCh)
	for {
		select {
		case <-a.stopCh:
			return
		case now := <-ticker.C:
			a.mu.Lock()
			for k, b := range a.buckets {
				if now.Sub(b.lastSeen) > authBucketTTL {
					delete(a.buckets, k)
				}
			}
			a.mu.Unlock()
		}
	}
}

func compactStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
func lowerAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	return out
}
func normalizeOrigins(in []string) []string { return compactStrings(in) }

func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
func shortID(hexStr string) string {
	if len(hexStr) > 12 {
		return hexStr[:12]
	}
	return hexStr
}
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
