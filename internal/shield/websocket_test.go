package shield

// websocket_test.go - RFC 6455 upgrade passthrough through the gateway.

import (
	"bufio"
	"crypto/sha1" // #nosec G505 -- RFC 6455 Sec-WebSocket-Accept is defined with SHA-1
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsTestKey is the client nonce for the handshake. It is computed, not
// hardcoded, so no scanner mistakes a protocol nonce for a credential.
var wsTestKey = base64.StdEncoding.EncodeToString([]byte("sift-websocket-test-nonce"))

// wsEchoUpstream accepts one WebSocket handshake, replies 101 with the
// RFC 6455 accept key, and echoes every byte back. hits counts handshakes so a
// test can prove the upstream was never dialed.
func wsEchoUpstream(hits *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !isWebSocketUpgrade(r.Header) {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + wsMagic))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = brw.Flush()
		buf := make([]byte, 512)
		for {
			n, err := brw.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = conn.Close()
	})
}

// wsHandshake writes a valid upgrade request and returns the response status
// line plus the raw connection positioned right after the headers.
func wsHandshake(t *testing.T, addr, origin string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req := "GET /ws HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsTestKey + "\r\nSec-WebSocket-Version: 13\r\n"
	if origin != "" {
		req += "Origin: " + origin + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return conn, br, strings.TrimSpace(status)
}

func TestWebSocketUpgradeTunnelsThroughGateway(t *testing.T) {
	var hits atomic.Int64
	gw, _ := newTestGateway(t, wsEchoUpstream(&hits), nil)
	front := httptest.NewServer(gw)
	defer front.Close()
	addr := strings.TrimPrefix(front.URL, "http://")

	// A browser Origin that names the host the client connected to is the
	// legitimate same-origin case and must pass.
	conn, br, status := wsHandshake(t, addr, "http://"+addr)
	defer conn.Close()
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("handshake status = %q, want 101", status)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream handshakes = %d, want 1", hits.Load())
	}

	if _, err := conn.Write([]byte("ping-through-shield")); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	echo := make([]byte, len("ping-through-shield"))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echo) != "ping-through-shield" {
		t.Fatalf("echo = %q", echo)
	}
}

func TestWebSocketCrossOriginRefusedBeforeUpstream(t *testing.T) {
	var hits atomic.Int64
	gw, _ := newTestGateway(t, wsEchoUpstream(&hits), nil)

	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", wsTestKey)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status = %d, want 403", rec.Code)
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream was dialed %d times for a CSWSH handshake, want 0", hits.Load())
	}
	if !strings.Contains(rec.Body.String(), "CSWSH") {
		t.Fatalf("body = %q, want a CSWSH explanation", rec.Body.String())
	}
}

func TestWebSocketNoOriginAllowed(t *testing.T) {
	var hits atomic.Int64
	gw, _ := newTestGateway(t, wsEchoUpstream(&hits), nil)
	front := httptest.NewServer(gw)
	defer front.Close()
	addr := strings.TrimPrefix(front.URL, "http://")

	// Non-browser clients (SDKs, servers) send no Origin at all.
	conn, _, status := wsHandshake(t, addr, "")
	defer conn.Close()
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("handshake status = %q, want 101", status)
	}
}

func TestWebSocketHandshakeBurstLimited(t *testing.T) {
	var hits atomic.Int64
	gw, _ := newTestGateway(t, wsEchoUpstream(&hits), func(c *Config) {
		c.BurstThreshold = 1
		c.BurstWindow = time.Minute
	})
	front := httptest.NewServer(gw)
	defer front.Close()
	addr := strings.TrimPrefix(front.URL, "http://")

	first, _, status := wsHandshake(t, addr, "")
	defer first.Close()
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		t.Fatalf("first handshake = %q, want 101", status)
	}
	second, _, status := wsHandshake(t, addr, "")
	defer second.Close()
	if !strings.HasPrefix(status, "HTTP/1.1 429") {
		t.Fatalf("second handshake = %q, want 429 (burst)", status)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream handshakes = %d, want 1 (the burst handshake never tunnels)", hits.Load())
	}
}
