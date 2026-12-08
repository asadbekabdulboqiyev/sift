package templates

// oast.go — a loopback interactsh (OAST) listener for templates that
// detect blind vulnerabilities: the template embeds {{interactsh-url}}
// somewhere the target will fetch (SSRF payload, XXE entity, header
// injection), and a callback proves the target was reached even when
// the HTTP response shows nothing.
//
// Scope, honestly: this is a *local* listener. The generated hostname
// is <token>.localhost:<port>, which resolvers on macOS/Linux map to
// 127.0.0.1 (RFC 6761), so callbacks are captured when the target can
// reach this machine's loopback. Against remote targets the name
// resolves to the target's own loopback and captures nothing — a real
// deployment needs a public interactsh server, which is future work.
// Matchers against part:interactsh_protocol therefore only ever fire
// on lab/local targets today; they never fabricate an interaction.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type oastInteraction struct {
	Protocol string
	Host     string
	Path     string
	Method   string
}

type oastListener struct {
	srv  *http.Server
	ln   net.Listener
	mu   sync.Mutex
	hits []oastInteraction
}

func startOASTListener() (*oastListener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("templates: oast listen: %w", err)
	}
	o := &oastListener{ln: ln}
	o.srv = &http.Server{
		Handler:           http.HandlerFunc(o.record),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = o.srv.Serve(ln) }()
	return o, nil
}

func (o *oastListener) record(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.hits = append(o.hits, oastInteraction{Protocol: "http", Host: r.Host, Path: r.URL.Path, Method: r.Method})
	o.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (o *oastListener) close() error {
	return o.srv.Close()
}

// port returns the ephemeral loopback port.
func (o *oastListener) port() int {
	return o.ln.Addr().(*net.TCPAddr).Port
}

// interactionsFor returns recorded interactions whose host carries token
// as its first DNS label.
func (o *oastListener) interactionsFor(token string) []oastInteraction {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []oastInteraction
	for _, hit := range o.hits {
		host := hit.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if firstLabel(host) == token {
			out = append(out, hit)
		}
	}
	return out
}

// waitFor polls until at least one interaction for token arrives or the
// timeout elapses; returns whatever was captured (possibly empty).
func (o *oastListener) waitFor(token string, timeout time.Duration) []oastInteraction {
	deadline := time.Now().Add(timeout)
	for {
		if hits := o.interactionsFor(token); len(hits) > 0 {
			return hits
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func firstLabel(host string) string {
	if i := strings.IndexByte(host, '.'); i >= 0 {
		return host[:i]
	}
	return host
}

func newOASTToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is vanishingly rare; fall back to a
		// time-derived token rather than failing the template run.
		return fmt.Sprintf("sift%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
