package templates

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

const sslTimeout = 15 * time.Second

// tlsVersionValue maps a Nuclei TLS version name to the crypto/tls constant.
// Empty means "let Go choose".
func tlsVersionValue(name string) (uint16, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "":
		return 0, true
	case "ssl30":
		return 0x0300, true // tls.VersionSSL30 was removed from the stdlib
	case "tls10":
		return tls.VersionTLS10, true
	case "tls11":
		return tls.VersionTLS11, true
	case "tls12":
		return tls.VersionTLS12, true
	case "tls13":
		return tls.VersionTLS13, true
	}
	return 0, false
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "ssl30"
	case tls.VersionTLS10:
		return "tls10"
	case tls.VersionTLS11:
		return "tls11"
	case tls.VersionTLS12:
		return "tls12"
	case tls.VersionTLS13:
		return "tls13"
	}
	return fmt.Sprintf("0x%04x", v)
}

// runSSL authorizes and performs one TLS handshake, returning a JSON document
// describing the negotiated connection and certificate (Nuclei's ssl
// response shape) plus the same fields flattened for DSL/matcher variables.
func runSSL(ctx context.Context, gate *scanner.Guard, address, minVer, maxVer string) (string, map[string]string, error) {
	if err := gate.AuthorizeTCP(ctx, address); err != nil {
		return "", nil, err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if ctrl := gate.DialControl(); ctrl != nil {
		dialer.Control = ctrl
	}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = raw.Close() }()

	minV, _ := tlsVersionValue(minVer)
	maxV, _ := tlsVersionValue(maxVer)
	// A scanner reaches self-signed and legacy endpoints; this probe sends
	// no credentials, so certificate verification is off by design.
	conn := tls.Client(raw, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // #nosec G402 -- scanner probe, no credentials sent
		MinVersion:         minV,
		MaxVersion:         maxV,
	})
	deadline := time.Now().Add(sslTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if herr := conn.HandshakeContext(ctx); herr != nil {
		return "", nil, herr
	}
	doc, fields := sslResponse(conn.ConnectionState(), host)
	return doc, fields, nil
}

// sslResponse renders the connection state as JSON and as flat string fields.
func sslResponse(state tls.ConnectionState, host string) (string, map[string]string) {
	fields := map[string]any{
		"tls_version": tlsVersionName(state.Version),
		"cipher":      tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		now := time.Now()
		fields["expired"] = now.After(cert.NotAfter)
		fields["not_before"] = cert.NotBefore.UTC().Format(time.RFC3339)
		fields["not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
		fields["subject_cn"] = cert.Subject.CommonName
		fields["issuer_cn"] = cert.Issuer.CommonName
		fields["subject_dn"] = cert.Subject.String()
		fields["issuer_dn"] = cert.Issuer.String()
		fields["serial"] = cert.SerialNumber.String()
		fields["dns_names"] = strings.Join(cert.DNSNames, ",")
		fields["emails"] = strings.Join(cert.EmailAddresses, ",")
		fields["self_signed"] = bytes.Equal(cert.RawSubject, cert.RawIssuer)
		fields["mismatched"] = cert.VerifyHostname(host) != nil
		fields["is_ca"] = cert.IsCA
		fields["days_left"] = int(cert.NotAfter.Sub(now).Hours() / 24)
	}
	data, _ := json.Marshal(fields) // map keys marshal sorted: deterministic
	flat := make(map[string]string, len(fields))
	for k, v := range fields {
		switch tv := v.(type) {
		case bool:
			flat[k] = strconv.FormatBool(tv)
		case int:
			flat[k] = strconv.Itoa(tv)
		default:
			flat[k] = fmt.Sprint(tv)
		}
	}
	return string(data), flat
}
