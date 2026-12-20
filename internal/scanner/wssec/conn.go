package wssec

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 defines the handshake accept key with SHA-1; it is a protocol constant, not a security primitive
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func deadlineFromContext(ctx context.Context, timeout time.Duration) time.Time {
	d := time.Now().Add(timeout)
	if ctx == nil {
		return d
	}
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

func validAccept(key, accept string) bool {
	if strings.TrimSpace(key) == "" || strings.TrimSpace(accept) == "" {
		return false
	}
	h := sha1.Sum([]byte(key + wsGUID)) // #nosec G401 -- RFC 6455 handshake accept key, not a security primitive
	want := base64.StdEncoding.EncodeToString(h[:])
	return accept == want
}

func randomKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

func dialAndHandshake(ctx context.Context, cfg Config, target *url.URL) (net.Conn, int, http.Header, string, error) {
	if ctx == nil {
		return nil, 0, nil, "", errors.New("wssec: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, nil, "", err
	}
	key, err := randomKey()
	if err != nil {
		return nil, 0, nil, "", fmt.Errorf("wssec: key: %w", err)
	}

	host := target.Hostname()
	port := target.Port()
	if port == "" {
		if target.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	d := &net.Dialer{Timeout: cfg.Timeout}
	var conn net.Conn
	if target.Scheme == "wss" {
		tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if cfg.Client != nil && cfg.Client.Transport != nil {
			if tr, ok := cfg.Client.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
				tlsCfg = tr.TLSClientConfig.Clone()
				if tlsCfg.ServerName == "" {
					tlsCfg.ServerName = host
				}
			}
		}
		conn, err = tls.DialWithDialer(d, "tcp", addr, tlsCfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, 0, nil, "", fmt.Errorf("wssec: dial %s: %w", redactText(addr, cfg), err)
	}

	_ = conn.SetDeadline(deadlineFromContext(ctx, cfg.Timeout))

	path := target.RequestURI()
	if path == "" {
		path = "/"
	}
	hostHeader := target.Host
	if hostHeader == "" {
		hostHeader = addr
	}

	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s\r\n", hostHeader)
	fmt.Fprintf(&b, "Upgrade: websocket\r\n")
	fmt.Fprintf(&b, "Connection: Upgrade\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\n", key)
	fmt.Fprintf(&b, "Origin: %s\r\n", cfg.Origin)

	// Extra headers from caller (e.g. Authorization). Never log them.
	// Avoid overriding critical handshake headers.
	skip := map[string]bool{
		"host": true, "upgrade": true, "connection": true,
		"sec-websocket-version": true, "sec-websocket-key": true,
		"sec-websocket-accept": true, "origin": true,
		"content-length": true,
	}
	for k, vals := range cfg.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if skip[lk] || lk == "" {
			continue
		}
		for _, v := range vals {
			v = strings.ReplaceAll(v, "\r", " ")
			v = strings.ReplaceAll(v, "\n", " ")
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&b, "\r\n")

	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		return nil, 0, nil, "", fmt.Errorf("wssec: handshake write: %w", err)
	}

	br := bufio.NewReader(conn)
	status, headers, err := readHTTPResponse(br)
	if err != nil {
		_ = conn.Close()
		return nil, 0, nil, "", fmt.Errorf("wssec: handshake read: %w", err)
	}

	// Wrap conn so buffered bytes remain readable.
	wrapped := &bufferedConn{Conn: conn, r: br}
	return wrapped, status, headers, key, nil
}

func readHTTPResponse(br *bufio.Reader) (int, http.Header, error) {
	// status line
	line, err := readLine(br)
	if err != nil {
		return 0, nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, nil, fmt.Errorf("malformed status line")
	}
	code := 0
	for i := 0; i < len(parts[1]); i++ {
		c := parts[1][i]
		if c < '0' || c > '9' {
			return 0, nil, fmt.Errorf("malformed status code")
		}
		code = code*10 + int(c-'0')
	}
	if code < 100 || code > 999 {
		return 0, nil, fmt.Errorf("invalid status code")
	}

	h := make(http.Header)
	for {
		line, err := readLine(br)
		if err != nil {
			return 0, nil, err
		}
		if line == "" {
			break
		}
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if k == "" {
			continue
		}
		h.Add(k, v)
	}
	return code, h, nil
}

func readLine(br *bufio.Reader) (string, error) {
	// limit line length to avoid abuse
	var sb strings.Builder
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			s := sb.String()
			s = strings.TrimSuffix(s, "\r")
			return s, nil
		}
		if sb.Len() >= 8192 {
			return "", errors.New("header line too long")
		}
		sb.WriteByte(b)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
