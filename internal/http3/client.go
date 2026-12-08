package http3

// LoadTransport is the HTTP/3 client transport used for load generation.
//
// It pools QUIC connections per host through quic-go's http3.Transport, but
// every dial is authorized exactly like the probe: all resolved UDP answers
// are checked through the control hook (fail-closed on any refusal), and the
// socket is created with the hook installed before a pinned literal peer is
// dialed. With a nil control it falls back to quic-go's default uncontrolled
// dial — tests and lab use only; scan paths always pass the gate's hook.
//
// Lifecycle note: each pooled connection owns a quic.Transport and a UDP
// socket created here. http3.Transport closes idle connections logically but
// cannot close transports it does not own, so this wrapper tracks every
// created transport+socket pair and releases them on CloseIdleConnections
// (the engine calls it at run teardown). Without that, a long-lived
// dashboard process would accumulate one leaked socket pair per pooled
// QUIC connection per run.

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	qhttp3 "github.com/quic-go/quic-go/http3"
)

// LoadTransport builds an HTTP/3 RoundTripper honoring the same dial-time
// authorization hook as ProbeWithGate. insecure disables TLS certificate
// verification (self-signed lab targets only, mirroring the probe).
func LoadTransport(control dialControlFunc, insecure bool) http.RoundTripper {
	lt := &loadTransport{
		tr: &qhttp3.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: insecure, // #nosec G402 -- explicit caller opt-in, same knob as the probe
				NextProtos:         []string{qhttp3.NextProtoH3},
				MinVersion:         tls.VersionTLS12,
			},
			QUICConfig: &quic.Config{
				KeepAlivePeriod: 15 * time.Second,
			},
		},
	}
	if control != nil {
		lt.tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			gen := lt.beginDial()
			conn, closers, err := dialLoadConn(ctx, addr, tlsCfg, cfg, control)
			if err == nil {
				lt.trackConn(gen, conn, closers)
			}
			return conn, err
		}
	}
	return lt
}

// trackedPair is one dialed QUIC connection's owned transport+socket,
// tagged with the generation in which its dial started.
type trackedPair struct {
	id      uint64
	gen     uint64
	closers []io.Closer
}

// loadTransport wraps qhttp3.Transport with ownership of the per-connection
// quic.Transports and UDP sockets the custom Dial creates.
type loadTransport struct {
	tr *qhttp3.Transport

	mu     sync.Mutex
	gen    uint64
	nextID uint64
	pairs  []trackedPair
}

func (l *loadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return l.tr.RoundTrip(req)
}

// beginDial captures the current generation for a dial about to start.
func (l *loadTransport) beginDial() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gen
}

// trackConn registers a freshly dialed connection's closers, unless a
// CloseIdleConnections generation boundary passed while the dial was in
// flight — then the pair belongs to a torn-down generation and is closed
// immediately instead of leaking past teardown. A watcher prunes the
// entry when the connection dies, so the registry does not accumulate
// closers for dead pooled connections.
func (l *loadTransport) track(progen uint64, closers []io.Closer) (uint64, bool) {
	l.mu.Lock()
	if progen != l.gen {
		l.mu.Unlock()
		for _, c := range closers {
			_ = c.Close()
		}
		return 0, false
	}
	l.nextID++
	id := l.nextID
	l.pairs = append(l.pairs, trackedPair{id: id, gen: progen, closers: closers})
	l.mu.Unlock()
	return id, true
}

func (l *loadTransport) trackConn(gen uint64, conn *quic.Conn, closers []io.Closer) {
	id, ok := l.track(gen, closers)
	if !ok {
		return
	}
	go func() {
		<-conn.Context().Done()
		l.removePair(id)
	}()
}

func (l *loadTransport) removePair(id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, p := range l.pairs {
		if p.id == id {
			l.pairs = append(l.pairs[:i], l.pairs[i+1:]...)
			return
		}
	}
}

// CloseIdleConnections releases pooled connections and every tracked
// socket/transport pair, and advances the generation so a dial racing
// teardown closes its pair on arrival instead of surviving it.
// Safe to call repeatedly and concurrently with RoundTrip: a later request
// simply dials a fresh connection in the new generation.
func (l *loadTransport) CloseIdleConnections() {
	l.tr.CloseIdleConnections()
	l.mu.Lock()
	l.gen++
	pairs := l.pairs
	l.pairs = nil
	l.mu.Unlock()
	for _, p := range pairs {
		for _, c := range p.closers {
			_ = c.Close()
		}
	}
}

// dialLoadConn resolves addr through the checked path and dials the first
// approved peer that completes a handshake. Fail-closed: a refused answer,
// an empty answer set, or a resolution error aborts before any socket opens.
func dialLoadConn(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config, control dialControlFunc) (*quic.Conn, []io.Closer, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("http3: invalid load target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, nil, fmt.Errorf("http3: invalid load target port %q", portStr)
	}
	peers, err := checkedUDPAddrs(ctx, host, port, control)
	if err != nil {
		return nil, nil, err
	}
	if len(peers) == 0 {
		return nil, nil, fmt.Errorf("http3: no approved UDP addresses for %q", host)
	}
	var lastErr error
	for _, peer := range peers {
		conn, tr, udpConn, derr := dialCheckedConn(ctx, peer, tlsCfg, cfg, control)
		if derr == nil {
			return conn, []io.Closer{tr, udpConn}, nil
		}
		lastErr = derr
	}
	return nil, nil, lastErr
}
