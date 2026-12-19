package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/crypto/pkcs12"
)

// TLSConfig configures client TLS/mTLS for the built http.Client.
// When InsecureSkipVerify is true it is only honored if AllowInsecure is also
// true; otherwise validation/build fails closed.
type TLSConfig struct {
	CertFile           string
	KeyFile            string
	P12File            string
	P12Password        string
	CAFile             string
	MinVersion         uint16
	InsecureSkipVerify bool
	// AllowInsecure must be explicitly set to true for InsecureSkipVerify to be
	// honored. This prevents accidental insecure configuration.
	AllowInsecure bool
}

// OAuth2Config configures bearer-token injection and refresh-token rotation.
// Token values are never logged and are not included in error messages.
type OAuth2Config struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	AccessToken  string
	RefreshToken string
	Scopes       []string
	// HTTPClient is used for the refresh-token request. When nil, a default
	// client with the same timeout as the parent config is used.
	HTTPClient *http.Client
	Extra      map[string]string
}

// Config configures the hardened HTTP client factory.
type Config struct {
	TLS       TLSConfig
	OAuth2    *OAuth2Config
	Timeout   time.Duration
	UserAgent string
}

// Validate checks the configuration for obvious errors before a client is built.
func (c *Config) Validate() error {
	if c.TLS.InsecureSkipVerify && !c.TLS.AllowInsecure {
		return errors.New("httpclient: insecure TLS requires AllowInsecure")
	}
	if c.TLS.MinVersion != 0 && !validTLSVersion(c.TLS.MinVersion) {
		return fmt.Errorf("httpclient: unsupported TLS minimum version: %d", c.TLS.MinVersion)
	}
	hasPEM := c.TLS.CertFile != "" || c.TLS.KeyFile != ""
	if hasPEM && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return errors.New("httpclient: both TLS cert and key files are required")
	}
	if hasPEM && c.TLS.P12File != "" {
		return errors.New("httpclient: configure either PEM cert/key or PKCS#12, not both")
	}
	if c.OAuth2 != nil {
		if c.OAuth2.TokenURL == "" {
			return errors.New("httpclient: oauth2 token URL is required")
		}
		if c.OAuth2.ClientID == "" {
			return errors.New("httpclient: oauth2 client ID is required")
		}
		// A refresh token is required to perform the 401-refresh flow safely.
		// AccessToken alone is allowed (static bearer), but refresh needs both URL and refresh token.
		// We don't force refresh token here because caller may only have access token;
		// refresh will fail gracefully at runtime if needed.
	}
	if c.Timeout < 0 {
		return errors.New("httpclient: timeout must not be negative")
	}
	return nil
}

func validTLSVersion(v uint16) bool {
	switch v {
	case tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13:
		return true
	default:
		return false
	}
}

// New builds a hardened *http.Client. It validates the config, configures mTLS
// (PEM or PKCS#12), applies a minimum TLS version (default TLS 1.2), and when
// OAuth2 is configured wraps transport with a refresh-on-401 RoundTripper.
func New(cfg Config) (*http.Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	tlsCfg, err := buildTLSConfig(cfg.TLS)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
		// Sensible defaults; keep connections reusable.
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	var rt http.RoundTripper = transport
	if cfg.UserAgent != "" {
		rt = &userAgentTransport{base: rt, userAgent: cfg.UserAgent}
	}
	if cfg.OAuth2 != nil {
		oauthRT, err := newOAuth2Transport(rt, *cfg.OAuth2, cfg.Timeout)
		if err != nil {
			return nil, err
		}
		rt = oauthRT
	}

	return &http.Client{
		Transport: rt,
		Timeout:   cfg.Timeout,
	}, nil
}

func buildTLSConfig(cfg TLSConfig) (*tls.Config, error) {
	minVersion := cfg.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}

	tlsCfg := &tls.Config{
		MinVersion: minVersion,
	}

	// Only honor insecure skip when explicitly allowed (Validate also enforces).
	if cfg.InsecureSkipVerify && cfg.AllowInsecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicitly gated by AllowInsecure + Validate
	}

	if cfg.CAFile != "" {
		pool, err := loadCAPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}

	switch {
	case cfg.CertFile != "" || cfg.KeyFile != "":
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("httpclient: load TLS key pair (cert %q, key %q): %w", cfg.CertFile, cfg.KeyFile, err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	case cfg.P12File != "":
		cert, err := loadP12(cfg.P12File, cfg.P12Password)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

func loadCAPool(caFile string) (*x509.CertPool, error) {
	// #nosec G304 -- CA file path is explicitly provided by trusted caller configuration.
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("httpclient: read CA file %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if ok := pool.AppendCertsFromPEM(b); !ok {
		return nil, fmt.Errorf("httpclient: CA file %q contains no valid certificates", caFile)
	}
	return pool, nil
}

func loadP12(p12File, password string) (tls.Certificate, error) {
	// #nosec G304 -- PKCS#12 file path is explicitly provided by trusted caller configuration.
	b, err := os.ReadFile(p12File)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("httpclient: read PKCS#12 file %q: %w", p12File, err)
	}

	privateKey, leaf, err := pkcs12.Decode(b, password)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("httpclient: decode PKCS#12 file %q: %w", p12File, err)
	}
	if leaf == nil {
		return tls.Certificate{}, fmt.Errorf("httpclient: PKCS#12 file %q contains no certificate", p12File)
	}
	if privateKey == nil {
		return tls.Certificate{}, fmt.Errorf("httpclient: PKCS#12 file %q contains no private key", p12File)
	}

	chain := [][]byte{leaf.Raw}
	// Include any additional certificates present in the P12 bundle.
	blocks, pemErr := pkcs12.ToPEM(b, password)
	if pemErr == nil {
		for _, block := range blocks {
			if block.Type != "CERTIFICATE" {
				continue
			}
			if bytes.Equal(block.Bytes, leaf.Raw) {
				continue
			}
			chain = append(chain, block.Bytes)
		}
	} else {
		// Fallback: try to decode extra certs by parsing all PEM blocks from raw PFX
		// is not possible; ToPEM is the supported way. Ignore non-fatal extra-cert failure
		// since leaf+key are already decoded.
		_ = pemErr
	}

	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}, nil
}

type userAgentTransport struct {
	base      http.RoundTripper
	userAgent string
}

func (t *userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := cloneRequest(req)
	if r.Header.Get("User-Agent") == "" {
		r.Header.Set("User-Agent", t.userAgent)
	}
	return t.base.RoundTrip(r)
}

// cloneRequest returns a shallow clone with cloned headers so we do not mutate
// the caller's request.
func cloneRequest(req *http.Request) *http.Request {
	r := req.Clone(req.Context())
	if r.Header == nil {
		r.Header = make(http.Header)
	} else {
		r.Header = r.Header.Clone()
	}
	return r
}

// isReplayable reports whether req can be replayed after a 401. Per contract:
// only replay when GetBody is non-nil or the body is empty.
func isReplayable(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.GetBody != nil
}

// resetBody recreates req.Body from GetBody for a replay attempt.
func resetBody(req *http.Request) error {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	if req.GetBody == nil {
		return errors.New("httpclient: request body is not replayable")
	}
	b, err := req.GetBody()
	if err != nil {
		return fmt.Errorf("httpclient: reset request body: %w", err)
	}
	req.Body = b
	return nil
}

// bearerHeaderValue formats a bearer token header value.
func bearerHeaderValue(token string) string {
	return "Bearer " + token
}

// sanitizeURL strips query/fragment for safe error messages (no tokens).
func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// ensureContext returns a non-nil context.
func ensureContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// avoid unused import in some builds
var _ = pem.EncodeToMemory
