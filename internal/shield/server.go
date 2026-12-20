// server.go - hardened HTTP server and upstream transport defaults.
//
// A reverse proxy in front of a bank must never let one peer hold a connection
// (or an upstream response) open indefinitely: slowloris and stalled upstreams
// turn into unbounded goroutine and memory growth. These constructors apply
// strict timeouts and caps, and every field stays overridable for tests.
package shield

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Hardened HTTP server defaults for `sift shield`.
const (
	DefaultReadHeaderTimeout = 10 * time.Second
	DefaultReadTimeout       = 30 * time.Second
	DefaultWriteTimeout      = 30 * time.Second
	DefaultIdleTimeout       = 60 * time.Second
	DefaultMaxHeaderBytes    = 1 << 20 // 1 MiB
)

// ServerOptions overrides the hardened HTTP server defaults. A zero field
// keeps the hardened default.
type ServerOptions struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
}

func orDuration(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

// NewHTTPServer returns an http.Server with the hardened reverse-proxy
// timeouts and header cap applied:
//
//   - ReadHeaderTimeout stops a slowloris client from holding a connection
//     open by trickling header bytes.
//   - ReadTimeout bounds the whole request read, including a slow body.
//   - WriteTimeout bounds how long a stalled upstream can pin a handler
//     goroutine on the write side.
//   - IdleTimeout reclaims keep-alive connections.
//   - MaxHeaderBytes caps header memory per connection.
func NewHTTPServer(addr string, handler http.Handler, opts ServerOptions) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: orDuration(opts.ReadHeaderTimeout, DefaultReadHeaderTimeout),
		ReadTimeout:       orDuration(opts.ReadTimeout, DefaultReadTimeout),
		WriteTimeout:      orDuration(opts.WriteTimeout, DefaultWriteTimeout),
		IdleTimeout:       orDuration(opts.IdleTimeout, DefaultIdleTimeout),
		MaxHeaderBytes:    opts.MaxHeaderBytes,
	}
	if srv.MaxHeaderBytes <= 0 {
		srv.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	return srv
}

// Hardened upstream transport defaults.
const (
	DefaultResponseHeaderTimeout = 30 * time.Second
	DefaultMaxConnsPerHost       = 256
	DefaultMaxIdleConnsPerHost   = 64
)

// HardenedTransport clones the default transport and bounds it for a proxy:
// a stalled upstream can occupy at most ResponseHeaderTimeout, and
// MaxConnsPerHost caps the connections (and therefore the goroutines) one
// upstream host can consume.
func HardenedTransport() *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{
			ResponseHeaderTimeout: DefaultResponseHeaderTimeout,
			MaxConnsPerHost:       DefaultMaxConnsPerHost,
			MaxIdleConnsPerHost:   DefaultMaxIdleConnsPerHost,
		}
	}
	t := base.Clone()
	t.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	t.MaxConnsPerHost = DefaultMaxConnsPerHost
	t.MaxIdleConnsPerHost = DefaultMaxIdleConnsPerHost
	return t
}

// ConfigureUpstreamTLS installs the upstream TLS policy on tr: TLS 1.2 is the
// floor, caPath is a PEM bundle for private bank CAs (added to the system
// roots), and insecureSkipVerify is the explicit opt-out for self-signed lab
// upstreams. Both are operator flags: nothing is relaxed by default.
func ConfigureUpstreamTLS(tr *http.Transport, caPath string, insecureSkipVerify bool) error {
	if tr == nil {
		return errors.New("shield: nil upstream transport")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if insecureSkipVerify {
		cfg.InsecureSkipVerify = true // #nosec G402 -- explicit operator opt-out for lab upstreams, never the default
	}
	if strings.TrimSpace(caPath) != "" {
		pemBytes, err := os.ReadFile(filepath.Clean(caPath)) // #nosec G304 -- operator-selected CA file
		if err != nil {
			return fmt.Errorf("shield: read upstream CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("shield: upstream CA %s contains no certificate", caPath)
		}
		cfg.RootCAs = pool
	}
	tr.TLSClientConfig = cfg
	return nil
}
