package alerting

// smtp.go — direct SMTP delivery implemented with net/textproto over a
// net.Conn. net/smtp is deliberately not used: it has no context support and
// hides the conversation we need for STARTTLS and strict reply checking.

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"sort"
	"strings"
	"time"
)

const (
	smtpTLSStartTLS = "starttls"
	smtpTLSImplicit = "implicit"
	smtpTLSNone     = "none"
)

var addressSanitizer = strings.NewReplacer("<", "", ">", "")

// SMTPConfig configures an SMTPNotifier. Addr is host:port, From is the
// envelope sender, and To is the recipient list; all three are required.
type SMTPConfig struct {
	// Addr is the relay address in host:port form. Required.
	Addr string
	// From is the envelope sender. Required.
	From string
	// To is the recipient list. At least one address is required.
	To []string
	// SubjectPrefix prefixes the generated subject. Defaults to "[sift]".
	SubjectPrefix string
	// ServerName overrides the TLS ServerName. It defaults to the host part
	// of Addr.
	ServerName string
	// Username enables AUTH PLAIN when the server advertises it and TLS is
	// active.
	Username string
	// Password is the AUTH PLAIN password; it is never written to an error.
	Password string
	// TLS selects "starttls" (the default when empty), "implicit" (TLS from
	// the first byte, typically port 465) or "none" (cleartext).
	TLS string
	// InsecureSkipVerify disables certificate verification for air-gapped
	// relays using private or self-signed certificates. Use with care.
	InsecureSkipVerify bool
	// Timeout bounds the dial, the whole conversation and every deadline.
	// Defaults to 10s.
	Timeout time.Duration
}

// SMTPNotifier delivers alerts to an SMTP relay. It is safe for concurrent
// use: each Notify opens its own connection.
type SMTPNotifier struct {
	cfg  SMTPConfig
	host string
}

// NewSMTPNotifier validates cfg and builds an SMTPNotifier. It returns an
// error wrapping ErrInvalidConfig when Addr, From or To is empty, when Addr
// is not host:port, or when TLS names an unknown mode.
func NewSMTPNotifier(cfg SMTPConfig) (*SMTPNotifier, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		return nil, fmt.Errorf("%w: smtp requires an address", ErrInvalidConfig)
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: smtp address %q must be host:port", ErrInvalidConfig, cfg.Addr)
	}
	if strings.TrimSpace(cfg.From) == "" {
		return nil, fmt.Errorf("%w: smtp requires a from address", ErrInvalidConfig)
	}
	if len(cfg.To) == 0 {
		return nil, fmt.Errorf("%w: smtp requires at least one recipient", ErrInvalidConfig)
	}
	for _, to := range cfg.To {
		if strings.TrimSpace(to) == "" {
			return nil, fmt.Errorf("%w: smtp recipient must not be empty", ErrInvalidConfig)
		}
	}
	mode := smtpMode(cfg.TLS)
	if cfg.TLS != "" && mode != cfg.TLS {
		return nil, fmt.Errorf("%w: smtp TLS mode %q", ErrInvalidConfig, cfg.TLS)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultNotifierTimeout
	}
	return &SMTPNotifier{cfg: cfg, host: host}, nil
}

// smtpMode maps an empty TLS config to the STARTTLS default.
func smtpMode(s string) string {
	switch s {
	case "":
		return smtpTLSStartTLS
	case smtpTLSStartTLS, smtpTLSImplicit, smtpTLSNone:
		return s
	default:
		return ""
	}
}

// Name returns "smtp".
func (n *SMTPNotifier) Name() string { return "smtp" }

// Notify opens a connection, performs the SMTP conversation and delivers e.
// Cancelling ctx aborts I/O by closing the socket; a deadline set from
// SMTPConfig.Timeout bounds the whole session. The password is never included
// in an error or in a log line.
func (n *SMTPNotifier) Notify(ctx context.Context, e Event) error {
	if n == nil {
		return errors.New("alerting: smtp: nil notifier")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("alerting: smtp: %w", err)
	}

	raw, err := (&net.Dialer{Timeout: n.cfg.Timeout}).DialContext(ctx, "tcp", n.cfg.Addr)
	if err != nil {
		return fmt.Errorf("alerting: smtp: dial: %w", err)
	}
	defer func() { _ = raw.Close() }()

	// A cancelled context must abort a blocked read or write immediately,
	// not wait for the deadline. The goroutine always exits when Notify does.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.SetDeadline(time.Now())
			_ = raw.Close()
		case <-stop:
		}
	}()

	if err := raw.SetDeadline(time.Now().Add(n.cfg.Timeout)); err != nil {
		return fmt.Errorf("alerting: smtp: set deadline: %w", err)
	}

	conn := raw
	if smtpMode(n.cfg.TLS) == smtpTLSImplicit {
		tc := tls.Client(raw, n.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("alerting: smtp: TLS handshake: %w", err)
		}
		conn = tc
	}

	s := &smtpSession{tp: textproto.NewConn(conn), raw: conn, cfg: n.cfg, host: n.host}
	if _, _, err := s.tp.ReadResponse(220); err != nil {
		return fmt.Errorf("alerting: smtp: greeting: %w", err)
	}
	ehlo, err := s.ehlo()
	if err != nil {
		return err
	}
	if smtpMode(n.cfg.TLS) == smtpTLSStartTLS && strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
		if err := s.startTLS(ctx); err != nil {
			return err
		}
		ehlo, err = s.ehlo()
		if err != nil {
			return err
		}
	}
	if err := s.auth(ehlo); err != nil {
		return err
	}
	if err := s.command(250, "MAIL FROM:<%s>", sanitizeAddress(n.cfg.From)); err != nil {
		return err
	}
	for _, to := range n.cfg.To {
		if err := s.command(250, "RCPT TO:<%s>", sanitizeAddress(to)); err != nil {
			return err
		}
	}
	if err := s.command(354, "DATA"); err != nil {
		return err
	}
	if err := s.writeMessage(e); err != nil {
		return err
	}
	if _, _, err := s.tp.ReadResponse(250); err != nil {
		return fmt.Errorf("alerting: smtp: DATA: %w", err)
	}
	_ = s.tp.PrintfLine("QUIT")
	return nil
}

// smtpSession carries one SMTP conversation. tp is replaced after STARTTLS.
type smtpSession struct {
	tp   *textproto.Conn
	raw  net.Conn
	cfg  SMTPConfig
	host string
}

// tlsConfig returns the TLS configuration used for implicit TLS.
func (n *SMTPNotifier) tlsConfig() *tls.Config {
	return tlsConfigFor(n.cfg, n.host)
}

// tlsConfigFor returns a TLS 1.2+ configuration with the configured or
// derived ServerName.
func tlsConfigFor(cfg SMTPConfig, host string) *tls.Config {
	name := cfg.ServerName
	if name == "" {
		name = host
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         name,
		InsecureSkipVerify: cfg.InsecureSkipVerify, // #nosec G402 -- explicit air-gapped private-CA opt-in.
	}
}

// ehlo sends EHLO and returns the multiline reply text for capability checks.
func (s *smtpSession) ehlo() (string, error) {
	if err := s.tp.PrintfLine("EHLO %s", sanitizeAddress(s.host)); err != nil {
		return "", fmt.Errorf("alerting: smtp: send EHLO: %w", err)
	}
	_, msg, err := s.tp.ReadResponse(250)
	if err != nil {
		return "", fmt.Errorf("alerting: smtp: EHLO: %w", err)
	}
	return msg, nil
}

// startTLS upgrades the current connection after a 220 reply.
func (s *smtpSession) startTLS(ctx context.Context) error {
	if err := s.tp.PrintfLine("STARTTLS"); err != nil {
		return fmt.Errorf("alerting: smtp: send STARTTLS: %w", err)
	}
	if _, _, err := s.tp.ReadResponse(220); err != nil {
		return fmt.Errorf("alerting: smtp: STARTTLS: %w", err)
	}
	if s.tp.R.Buffered() != 0 {
		return errors.New("alerting: smtp: buffered data before TLS handshake")
	}
	tc := tls.Client(s.raw, tlsConfigFor(s.cfg, s.host))
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("alerting: smtp: TLS handshake: %w", err)
	}
	s.raw = tc
	s.tp = textproto.NewConn(tc)
	return nil
}

// auth performs AUTH PLAIN when credentials are configured and advertised.
// It refuses to send credentials on an unencrypted connection and never
// echoes the server reply (which could contain the base64 credential).
func (s *smtpSession) auth(ehlo string) error {
	if s.cfg.Username == "" || !strings.Contains(strings.ToUpper(ehlo), "AUTH") {
		return nil
	}
	if _, ok := s.raw.(*tls.Conn); !ok {
		return errors.New("alerting: smtp: refusing AUTH PLAIN on an unencrypted connection")
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00" + s.cfg.Username + "\x00" + s.cfg.Password))
	if err := s.tp.PrintfLine("AUTH PLAIN %s", cred); err != nil {
		return fmt.Errorf("alerting: smtp: send AUTH: %w", err)
	}
	if _, _, err := s.tp.ReadResponse(235); err != nil {
		return errors.New("alerting: smtp: AUTH PLAIN rejected")
	}
	return nil
}

// command sends one line and requires the given reply code.
func (s *smtpSession) command(want int, format string, args ...any) error {
	if err := s.tp.PrintfLine(format, args...); err != nil {
		return fmt.Errorf("alerting: smtp: send command: %w", err)
	}
	if _, _, err := s.tp.ReadResponse(want); err != nil {
		return fmt.Errorf("alerting: smtp: command rejected: %w", err)
	}
	return nil
}

// writeMessage writes headers, a dot-stuffed body with sorted field lines,
// and the DATA terminator. Every value passes through sanitizeHeader.
func (s *smtpSession) writeMessage(e Event) error {
	prefix := s.cfg.SubjectPrefix
	if prefix == "" {
		prefix = "[sift]"
	}
	headers := [][2]string{
		{"From", sanitizeHeader(s.cfg.From)},
		{"To", sanitizeHeader(strings.Join(s.cfg.To, ", "))},
		{"Subject", sanitizeHeader(prefix + " " + e.Severity + ": " + e.Title)},
		{"X-Sift-Event", sanitizeHeader(e.Kind)},
		{"X-Sift-Severity", sanitizeHeader(e.Severity)},
	}
	for _, h := range headers {
		if err := s.tp.PrintfLine("%s: %s", h[0], h[1]); err != nil {
			return fmt.Errorf("alerting: smtp: write header: %w", err)
		}
	}
	if err := s.tp.PrintfLine(""); err != nil {
		return fmt.Errorf("alerting: smtp: write body: %w", err)
	}
	for _, line := range strings.Split(e.Message, "\n") {
		line = sanitizeHeader(strings.TrimSuffix(line, "\r"))
		if err := s.tp.PrintfLine("%s", dotStuff(line)); err != nil {
			return fmt.Errorf("alerting: smtp: write body: %w", err)
		}
	}
	if err := s.tp.PrintfLine(""); err != nil {
		return fmt.Errorf("alerting: smtp: write body: %w", err)
	}
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := s.tp.PrintfLine("%s: %s", sanitizeHeader(k), sanitizeHeader(e.Fields[k])); err != nil {
			return fmt.Errorf("alerting: smtp: write field: %w", err)
		}
	}
	if err := s.tp.PrintfLine("."); err != nil {
		return fmt.Errorf("alerting: smtp: terminate DATA: %w", err)
	}
	return nil
}

// dotStuff escapes a leading period as required by RFC 5321 DATA.
func dotStuff(line string) string {
	if strings.HasPrefix(line, ".") {
		return "." + line
	}
	return line
}

// sanitizeAddress strips angle brackets and control characters from an
// envelope address so it cannot close the bracket or add a new command.
func sanitizeAddress(s string) string {
	return addressSanitizer.Replace(sanitizeHeader(s))
}
