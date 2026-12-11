package templates

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

const (
	// tcpIdleTimeout ends a read once the peer has been silent this long:
	// enough for a slow banner, short enough that an interactive template
	// with several inputs does not stall.
	tcpIdleTimeout = 2 * time.Second
	// tcpTotalTimeout bounds a whole tcp probe (dial, writes, reads).
	tcpTotalTimeout = 20 * time.Second
)

// runTCP authorizes and executes one tcp probe: dial address, perform inputs
// in order (write, read), and return the raw response plus the responses of
// named inputs. useTLS wraps the connection in TLS (Nuclei `tls://` hosts).
func runTCP(ctx context.Context, gate *scanner.Guard, address string, inputs []TCPInput, readSize int, useTLS bool) (string, map[string]string, error) {
	if err := gate.AuthorizeTCP(ctx, address); err != nil {
		return "", nil, err
	}
	if readSize <= 0 {
		readSize = 4096
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	// Re-check the address actually dialed, exactly like the HTTP client.
	if ctrl := gate.DialControl(); ctrl != nil {
		dialer.Control = ctrl
	}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(tcpTotalTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if useTLS {
		host, _, _ := net.SplitHostPort(address)
		// A scanner reaches self-signed and legacy endpoints; this probe
		// sends no credentials, so certificate verification is off by
		// design (Nuclei behaves the same).
		tconn := tls.Client(conn, &tls.Config{ // #nosec G402 -- scanner probe, no credentials sent
			ServerName:         host,
			InsecureSkipVerify: true, // #nosec G402 -- scanner probe, no credentials sent
			// Explicit minimum (the Go client default): the dedicated TLS
			// scanner covers protocol probing; a template probe speaks a
			// modern TLS version only.
			MinVersion: tls.VersionTLS12,
		})
		_ = tconn.SetDeadline(deadline)
		if herr := tconn.HandshakeContext(ctx); herr != nil {
			return "", nil, herr
		}
		conn = tconn
	}

	var out []byte
	named := map[string]string{}
	for _, in := range inputs {
		data := []byte(in.Data)
		if in.Hex {
			decoded, herr := hex.DecodeString(strings.TrimSpace(in.Data))
			if herr != nil {
				return string(out), named, fmt.Errorf("tcp input: bad hex: %w", herr)
			}
			data = decoded
		}
		if len(data) > 0 {
			_ = conn.SetWriteDeadline(deadline)
			if _, werr := conn.Write(data); werr != nil {
				return string(out), named, werr
			}
		}
		limit := readSize - len(out)
		if in.Read > 0 && in.Read < limit {
			limit = in.Read
		}
		chunk := readTCP(conn, limit, deadline)
		out = append(out, chunk...)
		if in.Name != "" {
			named[in.Name] = string(chunk)
		}
		if len(out) >= readSize {
			break
		}
	}
	if len(inputs) == 0 {
		out = append(out, readTCP(conn, readSize, deadline)...)
	}
	return string(out), named, nil
}

// readTCP reads until the peer goes idle, closes, or max bytes arrive.
// Timeouts are a normal end of response, not an error.
func readTCP(conn net.Conn, max int, deadline time.Time) []byte {
	if max <= 0 {
		return nil
	}
	var out []byte
	buf := make([]byte, 4096)
	for len(out) < max {
		readBy := time.Now().Add(tcpIdleTimeout)
		if deadline.Before(readBy) {
			readBy = deadline
		}
		if !time.Now().Before(readBy) {
			break
		}
		_ = conn.SetReadDeadline(readBy)
		n, err := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			if len(out) > max {
				out = out[:max]
			}
		}
		if err != nil {
			break
		}
	}
	return out
}
