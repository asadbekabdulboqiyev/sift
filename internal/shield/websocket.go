// websocket.go - RFC 6455 upgrade passthrough.
//
// shield is a reverse proxy, so a WebSocket handshake is proxied, not spoken:
// the client's handshake is forwarded to the upstream, and when the upstream
// answers 101 the two connections are spliced byte for byte. What shield adds
// is the security decision *before* the tunnel: a browser Origin that does
// not belong to this service is refused (cross-site WebSocket hijacking), and
// the handshake counts against the same burst window as any other request.
package shield

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// isWebSocketUpgrade reports an RFC 6455 upgrade handshake.
func isWebSocketUpgrade(h http.Header) bool {
	if !strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// originHost extracts the host of an Origin header ("https://a.example:8443"
// -> "a.example:8443"). It returns "" for a missing or unparsable origin.
func originHost(origin string) string {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return ""
	}
	if i := strings.Index(origin, "://"); i >= 0 {
		origin = origin[i+3:]
	}
	if i := strings.IndexAny(origin, "/?#"); i >= 0 {
		origin = origin[:i]
	}
	return strings.ToLower(origin)
}

// checkWebSocketOrigin enforces same-origin for browser handshakes: an Origin
// must name the host the client connected to, or the upstream host it is
// proxied to. Non-browser clients (mobile SDKs, servers) send no Origin and are
// allowed. A cross-site Origin is the CSWSH signature and is refused.
func (g *Gateway) checkWebSocketOrigin(r *http.Request) error {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	oh := originHost(origin)
	if oh == "" {
		return fmt.Errorf("unparsable Origin %q", origin)
	}
	if oh == strings.ToLower(r.Host) || oh == strings.ToLower(g.upstream.Host) {
		return nil
	}
	return fmt.Errorf("cross-origin WebSocket handshake refused (CSWSH): Origin %q, Host %q", origin, r.Host)
}

// proxyWebSocket tunnels an upgrade request. The upstream round trip goes
// through the gateway's own client (so dial authorization, TLS material and
// connection limits all still apply); on 101 the hijacked client connection and
// the upstream's upgraded body are spliced in both directions.
func (g *Gateway) proxyWebSocket(w http.ResponseWriter, r *http.Request) {
	outURL := *g.upstream
	outURL.Path = singleJoiningSlash(g.upstream.Path, r.URL.Path)
	outURL.RawQuery = r.URL.RawQuery

	req := http.Request{
		Method:     r.Method,
		URL:        &outURL,
		Header:     make(http.Header, len(r.Header)),
		Host:       g.upstream.Host,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
	}
	req = *req.WithContext(r.Context())
	for k, vv := range r.Header {
		// The upgrade pair and the WebSocket handshake headers must survive:
		// the upstream computes Sec-WebSocket-Accept from the client's key.
		// Everything else is copied too; only proxy-specific headers go.
		switch http.CanonicalHeaderKey(k) {
		case "Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding":
			continue
		}
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	resp, err := g.client.Do(&req) // #nosec G704 -- upstream is operator-configured.
	if err != nil {
		g.writeUpstreamError(w)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		copyResponseHeaders(w.Header(), resp.Header)
		stripHopByHop(w.Header())
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	// 101: the transport hands back the upstream connection as a body that
	// implements io.ReadWriteCloser.
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		g.writeUpstreamError(w)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"sift shield: the server does not support connection hijacking"}`)
		return
	}
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()

	// Relay the upstream's 101 verbatim (effective: the accept key, protocol
	// and extensions the server chose).
	_, _ = io.WriteString(clientRW, "HTTP/1.1 101 Switching Protocols\r\n")
	for k, vv := range resp.Header {
		for _, v := range vv {
			_, _ = fmt.Fprintf(clientRW, "%s: %s\r\n", k, v)
		}
	}
	_, _ = io.WriteString(clientRW, "\r\n")
	if err := clientRW.Flush(); err != nil {
		return
	}

	// Splice. The buffered reader may already hold client frames that arrived
	// with the handshake, so reads go through it, writes through the raw conn.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientRW.Reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		done <- struct{}{}
	}()
	// A cancelled request context (shutdown, client gone) tears the tunnel down.
	select {
	case <-done:
	case <-r.Context().Done():
	}
	_ = clientConn.SetReadDeadline(time.Now())
	_ = upstream.Close()
}
