package siem

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRFC5424Exact(t *testing.T) {
	opts := SyslogOptions{Facility: FacilityLocal0, Hostname: "host1", AppName: "sift", ProcID: "42", EnterpriseID: 32473}
	ev := Event{
		Timestamp: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		Source:    "sift",
		Severity:  "high",
		Message:   "cert",
		Fields:    map[string]string{"event": "cert.issued"},
	}
	want := `<131>1 2026-12-18T10:00:00Z host1 sift 42 cert.issued [sift@32473 src="sift" sev="high"] ` +
		`CEF:0|Sift|Sift|0.19|cert.issued|cert|8|rt=1797588000000`
	if got := RFC5424(ev, opts); got != want {
		t.Fatalf("RFC5424:\n got %q\nwant %q", got, want)
	}
}

func TestRFC5424EscapingAndDefaults(t *testing.T) {
	ev := Event{Source: `src"with]chars\`, Severity: "bogus", Message: "m"}
	got := RFC5424(ev, SyslogOptions{AppName: "a b"}) // default facility 0, empty host/procid
	if !strings.Contains(got, `src\"with\]chars\\`) {
		t.Fatalf("structured data not escaped: %q", got)
	}
	if !strings.Contains(got, " - ab - ") {
		t.Fatalf("header fields not sanitized: %q", got)
	}
	if !strings.HasPrefix(got, "<5>1 ") { // facility 0 * 8 + notice(5)
		t.Fatalf("PRI = %q, want <5>", got[:5])
	}
}

func TestSyslogSeverity(t *testing.T) {
	cases := map[string]int{"critical": 2, "high": 3, "medium": 4, "low": 6, "": 5}
	for in, want := range cases {
		if got := SyslogSeverity(in); got != want {
			t.Errorf("SyslogSeverity(%q) = %d, want %d", in, got, want)
		}
	}
	if FacilityLocal0*8+SyslogSeverity("high") != 131 {
		t.Fatal("PRI arithmetic changed")
	}
}

// readFramed reads RFC 6587 octet-counted messages.
func readFramed(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	lenStr, err := r.ReadString(' ')
	if err != nil {
		t.Fatalf("read length: %v", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(lenStr))
	if err != nil {
		t.Fatalf("bad length %q: %v", lenStr, err)
	}
	buf := make([]byte, n)
	if _, err := ioReadFull(r, buf); err != nil {
		t.Fatalf("read message: %v", err)
	}
	return string(buf)
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestSyslogSinkDeliversOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	received := make(chan string, 3)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		for i := 0; i < 3; i++ {
			lenStr, err := r.ReadString(' ')
			if err != nil {
				return
			}
			n, _ := strconv.Atoi(strings.TrimSpace(lenStr))
			buf := make([]byte, n)
			if _, err := ioReadFull(r, buf); err != nil {
				return
			}
			received <- string(buf)
		}
	}()

	s, err := NewSyslogSink(SyslogConfig{Address: ln.Addr().String(), Options: SyslogOptions{Facility: FacilityLocal0, Hostname: "h", AppName: "sift", ProcID: "1"}})
	if err != nil {
		t.Fatalf("NewSyslogSink: %v", err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := s.Emit(context.Background(), Event{Timestamp: base, Source: "sift", Severity: "low", Message: "m", Fields: map[string]string{"i": strconv.Itoa(i)}}); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i := 0; i < 3; i++ {
		select {
		case msg := <-received:
			if !strings.Contains(msg, "CEF:0|Sift|Sift|") || !strings.Contains(msg, "i="+strconv.Itoa(i)) {
				t.Fatalf("message %d = %q", i, msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("message %d not received", i)
		}
	}
	st := s.Stats()
	if st.Delivered != 3 || st.Failed != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// selfSignedTLS builds an in-memory TLS server certificate.
func selfSignedTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return cert, pool
}

func TestSyslogSinkDeliversOverTLS(t *testing.T) {
	cert, pool := selfSignedTLS(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		received <- readFramed(t, bufio.NewReader(conn))
	}()

	s, err := NewSyslogSink(SyslogConfig{
		Address: ln.Addr().String(),
		TLS:     &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
		Options: SyslogOptions{AppName: "sift"},
	})
	if err != nil {
		t.Fatalf("NewSyslogSink: %v", err)
	}
	if err := s.Emit(context.Background(), Event{Source: "sift", Severity: "info", Message: "tls"}); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case msg := <-received:
		if !strings.Contains(msg, "tls") {
			t.Fatalf("message = %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TLS message not received")
	}
}

func TestSyslogSinkQueueFullFailsClosed(t *testing.T) {
	blocked := make(chan struct{})
	defer close(blocked)
	s, err := NewSyslogSink(SyslogConfig{
		Address:      "127.0.0.1:1",
		Queue:        1,
		MaxRetries:   1,
		WriteTimeout: 50 * time.Millisecond,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// A pipe whose other end is never read: writes block until the
			// deadline, so the worker stays busy while the queue fills.
			c1, _ := net.Pipe()
			go func() { <-blocked; _ = c1.Close() }()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewSyslogSink: %v", err)
	}
	var full bool
	for i := 0; i < 10; i++ {
		if err := s.Emit(context.Background(), Event{Severity: "low"}); errors.Is(err, ErrBufferFull) {
			full = true
			break
		}
	}
	if !full {
		t.Fatal("a full queue never reported ErrBufferFull")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Close(ctx)
	if s.Stats().Dropped == 0 {
		t.Fatal("dropped event not counted")
	}
}

func TestNewSyslogSinkValidation(t *testing.T) {
	if _, err := NewSyslogSink(SyslogConfig{}); err == nil {
		t.Fatal("empty address accepted")
	}
}
