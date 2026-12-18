package main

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
	"github.com/asadbekabdulboqiyev/sift/internal/quorum"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// certificate_revoke_cli.go - `Sift certificate revoke`: publish a signed
// revocation for one certificate.

func cmdCertificateRevoke() {
	fs := flag.NewFlagSet("certificate revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var (
		keyPath   string
		reason    string
		out       string
		trEnabled bool
		trWitness bool
	)
	fs.StringVar(&keyPath, "key", "", "issuer Ed25519 keypair PEM (default: persistent key in the Sift home)")
	fs.StringVar(&reason, "reason", "", "why the certificate is revoked")
	fs.StringVar(&out, "out", "", "output file (default: <certificate>.revoked.json)")
	fs.BoolVar(&trEnabled, "transparency", false, "anchor the revocation statement in the transparency log")
	fs.BoolVar(&trWitness, "witness", false, "cosign the transparency tree head after anchoring")
	if err := fs.Parse(os.Args[3:]); err != nil {
		fatal(fmt.Errorf("certificate revoke: %w", err))
	}
	path := fs.Arg(0)
	// Go's flag package stops at the first positional, so flags written after
	// the certificate path must be parsed again.
	if trailing := fs.Args(); len(trailing) > 1 && strings.HasPrefix(trailing[1], "-") {
		if err := fs.Parse(trailing[1:]); err != nil {
			fatal(fmt.Errorf("certificate revoke: %w", err))
		}
	}
	if path == "" {
		fatal(fmt.Errorf("usage: sift certificate revoke <cert.json> --key <issuer.pem> [--reason R] [--out F] [--transparency]"))
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected certificate
	if err != nil {
		fatal(fmt.Errorf("read certificate: %w", err))
	}
	var cert certificate.Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		fatal(fmt.Errorf("parse certificate: %w", err))
	}
	if err := certificate.Verify(&cert); err != nil {
		fatal(fmt.Errorf("refusing to revoke an invalid certificate: %w", err))
	}
	requireQuorum(quorum.ActionIssuerRevoke, cert.CertificateID)
	usedDefaultKey := keyPath == ""
	if usedDefaultKey {
		keyPath = defaultCertificateKeyPath()
	}
	kp, _, err := attest.LoadOrCreateKeypairPEM(keyPath)
	if err != nil {
		fatal(fmt.Errorf("load issuer key: %w", err))
	}
	if hex.EncodeToString(kp.Public) != cert.PublicKey {
		// Rotation archives the retired key beside the current one
		// ("<key>.<first-16-hex>.pem") so pre-rotation certificates can
		// still be revoked. With the default key, fall back to the
		// archive for this certificate's signer (full key must match);
		// an explicit --key is never overridden.
		revoked := false
		if usedDefaultKey && len(cert.PublicKey) >= 16 {
			if akp, aerr := attest.LoadKeypairPEM(keyPath + "." + strings.ToLower(cert.PublicKey)[:16] + ".pem"); aerr == nil &&
				strings.EqualFold(hex.EncodeToString(akp.Public), cert.PublicKey) {
				kp = akp
				revoked = true
			}
		}
		if !revoked {
			fatal(fmt.Errorf("this key did not issue the certificate (issuer %s…)", firstN(cert.PublicKey, 16)))
		}
	}
	payload, err := certificate.SignedPayload(&cert)
	if err != nil {
		fatal(err)
	}
	stmt, err := revocation.Sign(kp, "certificate", cert.CertificateID, payload, reason, time.Now())
	if err != nil {
		fatal(err)
	}
	tr := transparency.FromEnv()
	if trEnabled {
		tr.Enabled = true
	}
	if trWitness {
		tr.Witness = true
	}
	proof := revocation.Proof{Statement: stmt}
	if tr.Enabled {
		idx, _, did, aerr := tr.Anchor("revocation", cert.CertificateID, stmt.Marshal())
		if aerr != nil {
			fatal(fmt.Errorf("anchor revocation: %w", aerr))
		}
		if did {
			if _, _, cerr := tr.Cosign(); cerr != nil {
				fmt.Fprintf(os.Stderr, "warning: witness refused to cosign: %v\n", cerr)
			}
			b, berr := tr.Bundle(idx)
			if berr != nil {
				fatal(fmt.Errorf("revocation bundle: %w", berr))
			}
			proof.Bundle = &b
		}
	}
	cert.Revocation = &proof
	// Do not rewrite cert.HTML: DocumentSHA was computed over the not-revoked
	// rendering at issue time. Rewriting it with a revoked revocation block
	// would make the page hash disagree with the signed document hash and
	// every verify would fail with "document hash mismatch".

	outPath := out
	if outPath == "" {
		outPath = strings.TrimSuffix(path, filepath.Ext(path)) + ".revoked.json"
	}
	data, err := json.MarshalIndent(cert, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := atomicWriteFile(outPath, data, 0o644); err != nil { // #nosec G306 G703 -- caller-selected output
		fatal(err)
	}
	fmt.Printf("Revoked %s\n", cert.CertificateID)
	if reason != "" {
		fmt.Printf("  reason: %s\n", reason)
	}
	fmt.Printf("  proof:  %s\n", outPath)
	fmt.Printf("  logged: %v\n", proof.Logged())
}
