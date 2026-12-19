package alerting

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSMTPOptions struct {
	cert       tls.Certificate
	startTLS   bool
	auth       bool
	rejectAuth bool
}

type smtpCapture struct {
	mu           sync.Mutex
	mailFrom     string
	rcpts        []string
	subject      string
	data         string
	sawStartTLS  bool
	handshakeErr error
}

type smtpSnapshot struct {
	mailFrom     string
	rcpts        []string
	subject      string
	data         string
	sawStartTLS  bool
	handshakeErr error
}

func (c *smtpCapture) snapshot() smtpSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return smtpSnapshot{
		mailFrom:     c.mailFrom,
		rcpts:        append([]string(nil), c.rcpts...),
		subject:      c.subject,
		data:         c.data,
		sawStartTLS:  c.sawStartTLS,
		handshakeErr: c.handshakeErr,
	}
}

// fakeSMTP starts a one-shot SMTP server on loopback. It speaks just enough
// ESMTP for the notifier and captures the conversation for assertions.
func fakeSMTP(t *testing.T, opts fakeSMTPOptions) (string, *smtpCapture, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cap := &smtpCapture{}
	done := make(chan error, 1)
	go func() {
		defer ln.Close()
		var runErr error
		defer func() { done <- runErr }()

		conn, err := ln.Accept()
		if err != nil {
			runErr = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		tp := textproto.NewConn(conn)
		raw := conn
		tlsOn := false
		reply := func(line string) bool {
			if err := tp.PrintfLine("%s", line); err != nil {
				runErr = err
				return false
			}
			return true
		}

		if !reply("220 fake ESMTP ready") {
			return
		}
		for {
			line, err := tp.ReadLine()
			if err != nil {
				runErr = err
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				ehlo := "250-fake.example\r\n250-SIZE 10485760"
				if opts.startTLS && !tlsOn {
					ehlo += "\r\n250-STARTTLS"
				}
				if opts.auth {
					ehlo += "\r\n250 AUTH PLAIN"
				} else {
					ehlo += "\r\n250 HELP"
				}
				if !reply(ehlo) {
					return
				}

			case cmd == "STARTTLS":
				cap.mu.Lock()
				cap.sawStartTLS = true
				cap.mu.Unlock()
				if !reply("220 Ready to start TLS") {
					return
				}
				tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{opts.cert}})
				if err := tc.Handshake(); err != nil {
					cap.mu.Lock()
					cap.handshakeErr = err
					cap.mu.Unlock()
					runErr = err
					return
				}
				raw = tc
				tlsOn = true
				tp = textproto.NewConn(tc)

			case strings.HasPrefix(cmd, "AUTH"):
				if opts.rejectAuth {
					if !reply("535 authentication rejected") {
						return
					}
					continue
				}
				if !reply("235 authentication accepted") {
					return
				}

			case strings.HasPrefix(cmd, "MAIL FROM:"):
				cap.mu.Lock()
				cap.mailFrom = strings.TrimSpace(line[len("MAIL FROM:"):])
				cap.mu.Unlock()
				if !reply("250 OK") {
					return
				}

			case strings.HasPrefix(cmd, "RCPT TO:"):
				rcpt := strings.TrimSpace(line[len("RCPT TO:"):])
				cap.mu.Lock()
				cap.rcpts = append(cap.rcpts, rcpt)
				cap.mu.Unlock()
				if !reply("250 OK") {
					return
				}

			case cmd == "DATA":
				if !reply("354 End data with <CR><LF>.<CR><LF>") {
					return
				}
				var body strings.Builder
				for {
					l, err := tp.ReadLine()
					if err != nil {
						runErr = err
						return
					}
					if l == "." {
						break
					}
					body.WriteString(l)
					body.WriteString("\n")
				}
				data := body.String()
				cap.mu.Lock()
				cap.data = data
				for _, header := range strings.Split(data, "\n") {
					if strings.HasPrefix(header, "Subject:") {
						cap.subject = strings.TrimSpace(strings.TrimPrefix(header, "Subject:"))
					}
				}
				cap.mu.Unlock()
				if !reply("250 accepted") {
					return
				}

			case cmd == "QUIT":
				reply("221 bye")
				return

			default:
				if !reply("500 unknown command") {
					return
				}
			}
		}
	}()
	return ln.Addr().String(), cap, done
}

func waitSMTPDone(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(4 * time.Second):
		t.Fatal("fake SMTP server did not finish")
		return nil
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestSMTPNotifierPlaintext(t *testing.T) {
	addr, cap, done := fakeSMTP(t, fakeSMTPOptions{})
	n, err := NewSMTPNotifier(SMTPConfig{
		Addr:          addr,
		From:          "sift@example.com",
		To:            []string{"ops1@example.com", "ops2@example.com"},
		SubjectPrefix: "[sift]",
		TLS:           "none",
		Timeout:       3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPNotifier: %v", err)
	}
	if n.Name() != "smtp" {
		t.Fatalf("Name() = %q, want smtp", n.Name())
	}
	ev := Event{
		Kind:     KindDrift,
		Severity: SeverityCritical,
		Title:    "config drift\r\nBcc: evil@example.com",
		Message:  "baseline changed",
		Fields: map[string]string{
			"z": "last",
			"a": "first\r\nBcc: evil2@example.com",
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.Notify(ctx, ev); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if err := waitSMTPDone(t, done); err != nil {
		t.Fatalf("fake SMTP server: %v", err)
	}

	s := cap.snapshot()
	if s.mailFrom != "<sift@example.com>" {
		t.Fatalf("MAIL FROM = %q", s.mailFrom)
	}
	if len(s.rcpts) != 2 || s.rcpts[0] != "<ops1@example.com>" || s.rcpts[1] != "<ops2@example.com>" {
		t.Fatalf("RCPT TO = %q, want both recipients", s.rcpts)
	}
	if want := "[sift] critical: config driftBcc: evil@example.com"; s.subject != want {
		t.Fatalf("Subject = %q, want %q", s.subject, want)
	}
	if strings.ContainsAny(s.subject, "\r\n") {
		t.Fatalf("Subject contains CR/LF: %q", s.subject)
	}
	if !strings.Contains(s.data, "baseline changed") {
		t.Fatalf("body does not contain the message: %q", s.data)
	}
	for _, line := range strings.Split(s.data, "\n") {
		if strings.HasPrefix(line, "Bcc:") {
			t.Fatalf("field injection created a new header: %q", line)
		}
	}
	a := strings.Index(s.data, "a: firstBcc: evil2@example.com")
	z := strings.Index(s.data, "z: last")
	if a < 0 || z < 0 || a > z {
		t.Fatalf("fields missing or unsorted: %q", s.data)
	}
}

func TestSMTPNotifierSTARTTLS(t *testing.T) {
	addr, cap, done := fakeSMTP(t, fakeSMTPOptions{
		cert:     selfSignedCert(t),
		startTLS: true,
		auth:     true,
	})
	n, err := NewSMTPNotifier(SMTPConfig{
		Addr:               addr,
		From:               "sift@example.com",
		To:                 []string{"soc@example.com"},
		TLS:                "starttls",
		InsecureSkipVerify: true,
		Username:           "relay-user",
		Password:           "super-secret",
		Timeout:            3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPNotifier: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.Notify(ctx, Event{Kind: KindQuorum, Severity: SeverityWarning, Title: "approved"}); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if err := waitSMTPDone(t, done); err != nil {
		t.Fatalf("fake SMTP server: %v", err)
	}
	s := cap.snapshot()
	if !s.sawStartTLS {
		t.Fatal("server did not receive STARTTLS")
	}
	if s.handshakeErr != nil {
		t.Fatalf("TLS handshake failed on the server: %v", s.handshakeErr)
	}
	if s.mailFrom != "<sift@example.com>" || len(s.rcpts) != 1 {
		t.Fatalf("envelope after STARTTLS = %q / %q", s.mailFrom, s.rcpts)
	}
	if !strings.Contains(s.data, "approved") {
		t.Fatalf("body after STARTTLS = %q", s.data)
	}
}

func TestSMTPNotifierNeverIncludesPasswordInErrors(t *testing.T) {
	addr, _, done := fakeSMTP(t, fakeSMTPOptions{
		cert:       selfSignedCert(t),
		startTLS:   true,
		auth:       true,
		rejectAuth: true,
	})
	n, err := NewSMTPNotifier(SMTPConfig{
		Addr:               addr,
		From:               "sift@example.com",
		To:                 []string{"soc@example.com"},
		TLS:                "starttls",
		InsecureSkipVerify: true,
		Username:           "relay-user",
		Password:           "super-secret",
		Timeout:            3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPNotifier: %v", err)
	}
	err = n.Notify(context.Background(), Event{Title: "test"})
	if err == nil || !strings.Contains(err.Error(), "AUTH PLAIN rejected") {
		t.Fatalf("Notify error = %v, want AUTH rejection", err)
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("error leaked the password: %v", err)
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00relay-user\x00super-secret"))
	if strings.Contains(err.Error(), cred) {
		t.Fatalf("error leaked the encoded credential: %v", err)
	}
	_ = waitSMTPDone(t, done)
}

func TestSMTPConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  SMTPConfig
	}{
		{"empty addr", SMTPConfig{From: "a@b", To: []string{"c@d"}}},
		{"addr without port", SMTPConfig{Addr: "mail.example.com", From: "a@b", To: []string{"c@d"}}},
		{"empty from", SMTPConfig{Addr: "127.0.0.1:25", To: []string{"c@d"}}},
		{"empty recipients", SMTPConfig{Addr: "127.0.0.1:25", From: "a@b"}},
		{"empty recipient", SMTPConfig{Addr: "127.0.0.1:25", From: "a@b", To: []string{""}}},
		{"unknown TLS mode", SMTPConfig{Addr: "127.0.0.1:25", From: "a@b", To: []string{"c@d"}, TLS: "ssl"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, err := NewSMTPNotifier(tc.cfg)
			if n != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewSMTPNotifier = (%v, %v), want ErrInvalidConfig", n, err)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "alerting:") {
				t.Fatalf("error %q is not prefixed with alerting:", err)
			}
		})
	}
}
