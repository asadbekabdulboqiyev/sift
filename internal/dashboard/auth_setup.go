package dashboard

import "time"

// AuthOptions configures the dashboard control-plane gate from CLI flags or
// environment configuration. Sift open-core supports single-operator local auth.
type AuthOptions struct {
	Tokens         []string
	APIKeyHashes   []string
	AllowedOrigins []string
	RateLimitRPS   float64
	RateLimitBurst int
	TrustProxy     bool
	AllowAnonymous bool
}

func (o AuthOptions) HasCredentials() bool {
	return len(o.Tokens) > 0 || len(o.APIKeyHashes) > 0
}

func (s *Server) ApplyAuth(opt AuthOptions) *Auth {
	if !opt.HasCredentials() {
		return nil
	}
	a := NewAuth(AuthConfig{
		BearerTokens:   opt.Tokens,
		APIKeyHashes:   opt.APIKeyHashes,
		AllowedOrigins: opt.AllowedOrigins,
		RateLimitRPS:   opt.RateLimitRPS,
		RateLimitBurst: opt.RateLimitBurst,
		TrustProxy:     opt.TrustProxy,
	})
	s.auth = a
	s.SetAuthMiddleware(a.Middleware)
	_ = time.Minute // keep time import stable if edited later
	return a
}
