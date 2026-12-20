package main

// certificate_cosign_cli.go - `sift certificate cosign`: append a second
// officer's Ed25519 approval to an ss-cert/v6 certificate.

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func cmdCertificateCosign() {
	fs := flag.NewFlagSet("certificate cosign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var (
		keyPath  string
		officer  string
		out      string
		signedAt string
	)
	fs.StringVar(&keyPath, "key", "", "co-signer Ed25519 keypair PEM (required; must differ from the issuer key)")
	fs.StringVar(&officer, "officer", "", "co-signer officer name (required)")
	fs.StringVar(&out, "out", "", "output file (default: overwrite the input certificate)")
	fs.StringVar(&signedAt, "signed-at", "", "RFC 3339 co-signature timestamp (default: now)")
	if err := fs.Parse(os.Args[3:]); err != nil {
		fatal(fmt.Errorf("certificate cosign: %w", err))
	}
	path := fs.Arg(0)
	// Go's flag package stops at the first positional, so flags after the
	// certificate path are parsed again.
	if trailing := fs.Args(); len(trailing) > 1 && strings.HasPrefix(trailing[1], "-") {
		if err := fs.Parse(trailing[1:]); err != nil {
			fatal(fmt.Errorf("certificate cosign: %w", err))
		}
	}
	if path == "" || strings.TrimSpace(keyPath) == "" || strings.TrimSpace(officer) == "" {
		fatal(fmt.Errorf("usage: sift certificate cosign <cert.json> --key <officer.pem> --officer <name> [--out F] [--signed-at RFC3339]"))
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected certificate
	if err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		fatal(fmt.Errorf("parse certificate: %w", err))
	}
	if cert.Version != certificate.VersionV6 {
		fatal(fmt.Errorf("co-signing applies to ss-cert/v6 certificates, got %q", cert.Version))
	}
	if err := certificate.Verify(&cert); err != nil {
		fatal(fmt.Errorf("refusing to co-sign an invalid certificate: %w", err))
	}
	kp, err := attest.LoadKeypairPEM(keyPath)
	if err != nil {
		fatal(fmt.Errorf("load co-signer key: %w", err))
	}
	if hex.EncodeToString(kp.Public) == cert.PublicKey {
		fatal(fmt.Errorf("the co-signer key is the issuer key: a second officer must hold a different key"))
	}
	if strings.TrimSpace(signedAt) == "" {
		signedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := certificate.Cosign(kp, &cert, officer, signedAt); err != nil {
		fatal(fmt.Errorf("cosign: %w", err))
	}
	// The primary seal must still verify with the appended co-signature.
	if err := certificate.Verify(&cert); err != nil {
		fatal(fmt.Errorf("co-signed certificate does not verify: %w", err))
	}
	target := out
	if strings.TrimSpace(target) == "" {
		target = path
	}
	buf, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Clean(target), append(buf, '\n'), 0o600); err != nil {
		fatal(fmt.Errorf("write certificate: %w", err))
	}
	fmt.Printf("  co-signed  %s\n", target)
	fmt.Printf("  officer    %s\n", officer)
	fmt.Printf("  key        %s…\n", hex.EncodeToString(kp.Public)[:16])
	fmt.Printf("  cosigners  %d\n", len(cert.Cosignatures))
}
