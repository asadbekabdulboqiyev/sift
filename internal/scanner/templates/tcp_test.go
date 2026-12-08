package templates

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/core"
)

// tcpEcho starts a one-shot TCP listener that records what it received and
// replies with a banner.
func tcpEcho(t *testing.T, banner string) (port int, received chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	received = make(chan string, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 256)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := conn.Read(buf)
		received <- string(buf[:n])
		_, _ = fmt.Fprint(conn, banner)
	}()
	return ln.Addr().(*net.TCPAddr).Port, received
}

// A Nuclei tcp block lowers onto a tcp-protocol Request, writes its inputs and
// matches the raw response.
func TestNucleiTCPBlockRuns(t *testing.T) {
	port, received := tcpEcho(t, "HELLO world\n")
	tmpl, err := Parse([]byte(fmt.Sprintf(`
id: tcp-banner-probe
info:
  name: TCP banner
  severity: info
tcp:
  - host:
      - "{{Hostname}}"
    port: %d
    inputs:
      - data: "PING\r\n"
    matchers:
      - type: word
        part: raw
        words: ["HELLO world"]
`, port)))
	if err != nil {
		t.Fatalf("Parse tcp template: %v", err)
	}
	if len(tmpl.Requests) != 1 || tmpl.Requests[0].Protocol != "tcp" {
		t.Fatalf("lowered requests = %+v, want one tcp request", tmpl.Requests)
	}
	findings, errs := Run(context.Background(), "http://127.0.0.1", testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	select {
	case got := <-received:
		if got != "PING\r\n" {
			t.Errorf("server received %q, want PING\\r\\n", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never received the input")
	}
}

// Hex inputs are decoded before sending.
func TestTCPHexInput(t *testing.T) {
	port, received := tcpEcho(t, "ok")
	tmpl, err := Parse([]byte(fmt.Sprintf(`
id: tcp-hex-probe
info: {name: TCP hex, severity: info}
tcp:
  - host: ["{{Hostname}}"]
    port: %d
    inputs:
      - data: "48454c4c4f"
        type: hex
    matchers:
      - type: word
        words: ["ok"]
`, port)))
	if err != nil {
		t.Fatalf("Parse tcp hex template: %v", err)
	}
	if _, errs := Run(context.Background(), "http://127.0.0.1", testGuard(t, false), []Template{tmpl}); len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	select {
	case got := <-received:
		if got != "HELLO" {
			t.Errorf("server received %q, want HELLO (hex-decoded)", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never received the input")
	}
}

// tls:// hosts wrap the connection in TLS.
func TestTCPTLSHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "tls-ok")
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	tmpl, err := Parse([]byte(fmt.Sprintf(`
id: tcp-tls-probe
info: {name: TCP TLS, severity: info}
tcp:
  - host: ["tls://{{Hostname}}"]
    port: %d
    inputs:
      - data: "GET / HTTP/1.0\r\n\r\n"
    matchers:
      - type: word
        words: ["tls-ok"]
`, port)))
	if err != nil {
		t.Fatalf("Parse tls template: %v", err)
	}
	findings, errs := Run(context.Background(), "http://127.0.0.1", testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 over TLS", len(findings))
	}
}

// Empty inputs read a banner without sending, and named inputs expose each
// read as a matcher part (Nuclei's `name:` on an input).
func TestTCPNamedInputs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 SMTP ready\r\n")
		buf := make([]byte, 64)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprint(conn, "250-ehlo-ok\r\n")
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	tmpl, err := Parse([]byte(fmt.Sprintf(`
id: tcp-named-inputs
info: {name: SMTP banner, severity: info}
tcp:
  - host: ["{{Hostname}}"]
    port: %d
    inputs:
      - data: ""
        read: 64
        name: banner
      - data: "EHLO x\r\n"
        read: 64
        name: ehlo
    matchers:
      - type: dsl
        dsl:
          - "contains(banner, '220 SMTP') && contains(ehlo, '250-ehlo-ok')"
`, port)))
	if err != nil {
		t.Fatalf("Parse named-input template: %v", err)
	}
	findings, errs := Run(context.Background(), "http://127.0.0.1", testGuard(t, false), []Template{tmpl})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (banner and ehlo parts matched)", len(findings))
	}
}

// TCP probes are gated like every other probe: an unauthorized address never
// connects, and dry-run sends nothing.
func TestTCPGate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port

	restricted, err := scanner.NewGuard(scanner.GuardConfig{
		Allow: []string{"allowed.example"}, RPS: 100, MaxRequests: 10, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTCP(context.Background(), restricted, fmt.Sprintf("127.0.0.1:%d", port), nil, 64, false); !errors.Is(err, core.ErrOutOfScope) {
		t.Fatalf("unauthorized tcp error = %v, want ErrOutOfScope", err)
	}
	if _, _, err := runTCP(context.Background(), testGuard(t, true), fmt.Sprintf("127.0.0.1:%d", port), nil, 64, false); !errors.Is(err, core.ErrDryRun) {
		t.Fatalf("dry-run tcp error = %v, want ErrDryRun", err)
	}
}
