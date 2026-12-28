package engine

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/fingerprint"
	"github.com/asadbekabdulboqiyev/sift/internal/httpclient"
)

// engine_prewarm.go - pre-warmed connections: a ring of ready HTTP
// clients so the first requests of a run do not pay the handshake.

// prewarmClient is a single pre-warmed HTTP client bound to its own transport.
// Each instance holds an established TCP+TLS connection ready for immediate use.
type prewarmClient struct {
	client    *http.Client
	transport *http.Transport
}

// prewarmRing is a lock-free ring buffer for round-robin distribution of
// pre-warmed clients across virtual users.
type prewarmRing struct {
	clients []*prewarmClient
	next    atomic.Uint64
}

func (r *prewarmRing) get() *http.Client {
	if len(r.clients) == 0 {
		return nil
	}
	idx := r.next.Add(1) - 1
	return r.clients[idx%uint64(len(r.clients))].client
}

func (r *prewarmRing) closeAll() {
	for _, pc := range r.clients {
		pc.transport.CloseIdleConnections()
	}
	r.clients = nil
}

// preWarmTargetURL returns the resolved URL to use for connection pre-warming.
// It picks the first HTTP step's full URL.
func (e *Engine) preWarmTargetURL() string {
	for _, step := range e.scenario.Steps {
		if step.Type == "" || step.Type == "http" {
			u := step.URL
			if e.scenario.BaseURL != "" {
				u = strings.TrimRight(e.scenario.BaseURL, "/") + "/" + strings.TrimLeft(u, "/")
			}
			return u
		}
	}
	if e.scenario.BaseURL != "" {
		return e.scenario.BaseURL
	}
	return ""
}

// preWarmConnections opens count TCP+TLS connections to the target before the
// test starts, eliminating handshake latency from the first request each virtual
// user sends. Each connection gets its own http.Transport and http.Client stored
// in a lock-free ring buffer for round-robin distribution.
func (e *Engine) preWarmConnections(count int) {
	// HTTP/3-only scenarios have no TCP connections to pre-warm: QUIC dials
	// are pooled by the H3 transport instead, and a TCP probe of a UDP-only
	// target would only print a misleading "cannot reach".
	hasHTTP := false
	for _, step := range e.scenario.Steps {
		if step.Type == "" || step.Type == "http" {
			hasHTTP = true
			break
		}
	}
	if !hasHTTP {
		return
	}
	target := e.preWarmTargetURL()
	if target == "" || count <= 0 {
		return
	}

	// Quick TCP reachability check before spawning goroutines.
	parsed, err := url.Parse(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Pre-warm: bad URL %s: %v\n", target, err)
		return
	}
	host := parsed.Host
	conn, err := (&net.Dialer{
		Timeout: 10 * time.Second,
		Control: e.dialControl,
	}).Dial("tcp", host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Pre-warm: cannot reach %s: %v\n", host, err)
		return
	}
	_ = conn.Close()

	ring := &prewarmRing{clients: make([]*prewarmClient, count)}
	done := make(chan struct{}, count)
	sem := make(chan struct{}, 64) // limit concurrency

	for i := 0; i < count; i++ {
		sem <- struct{}{}
		go func(idx int) {
			defer func() { <-sem; done <- struct{}{} }()

			transport := baseTransportWithControl(true, fingerprint.Profile(e.scenario.Profile.TLSFingerprint), e.dialControl, 1, e.scenario.Profile.InsecureSkipVerify)
			if err := httpclient.ApplyTransport(transport, e.httpCfg); err != nil {
				transport.CloseIdleConnections()
				ring.clients[idx] = nil
				return
			}
			prewarmRT, err := httpclient.Wrap(transport, e.httpCfg)
			if err != nil {
				transport.CloseIdleConnections()
				ring.clients[idx] = nil
				return
			}
			transport.MaxIdleConns = 1
			transport.MaxIdleConnsPerHost = 1
			transport.MaxConnsPerHost = 1
			client := &http.Client{
				Transport:     prewarmRT,
				Timeout:       e.timeout,
				CheckRedirect: checkRedirect,
			}
			// Trigger the actual TCP+TLS handshake by issuing a HEAD
			// request. The response is discarded; the connection is what
			// matters — it will be reused by Go's transport pool.
			resp, err := client.Head(target)
			if err != nil {
				transport.CloseIdleConnections()
				ring.clients[idx] = nil
				return
			}
			_ = resp.Body.Close()
			ring.clients[idx] = &prewarmClient{client: client, transport: transport}
		}(i)
	}
	for i := 0; i < count; i++ {
		<-done
	}

	// Remove any failed slots.
	var active []*prewarmClient
	for _, pc := range ring.clients {
		if pc != nil {
			active = append(active, pc)
		}
	}
	ring.clients = active
	// Install only the client slice: assigning the whole struct would copy
	// the atomic counter inside prewarmRing (a lock value).
	e.prewarmed.clients = ring.clients
}
