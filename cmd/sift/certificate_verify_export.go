package main

// certificate_verify_export.go - verifying the interoperability exports of a
// sealed certificate: the W3C Verifiable Credential 2.0 (its data-integrity
// proof) and the X.509 attestation carrier (its container signature and Sift
// extension). Both embed the ss-cert issuer key, so the trust store pins them
// like any other copy.
//
// The authoritative seal is always the ss-cert Ed25519 signature inside the
// exported evidence; these checks prove the export itself was not edited.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// isX509Export reports whether data is a PEM certificate block.
func isX509Export(data []byte) bool {
	block, _ := pem.Decode(data)
	return block != nil && block.Type == "CERTIFICATE"
}

// isW3CVCExport reports whether data is a W3C Verifiable Credential carrying a
// Sift certificate.
func isW3CVCExport(data []byte) bool {
	var probe struct {
		CredentialSubject map[string]json.RawMessage `json:"credentialSubject"`
		Proof             json.RawMessage            `json:"proof"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return false
	}
	_, hasCert := probe.CredentialSubject["siftCertificate"]
	return hasCert && len(probe.Proof) > 0
}

// verifyExportFile verifies an export when data is one, and reports whether it
// handled the file.
func verifyExportFile(path string, data []byte, store *attest.TrustStore, requireAnchor, quiet bool) bool {
	switch {
	case isX509Export(data):
		verifyX509Export(path, data, store, requireAnchor, quiet)
		return true
	case isW3CVCExport(data):
		verifyVCExport(path, data, store, requireAnchor, quiet)
		return true
	}
	return false
}

func exportInvalid(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "INVALID — "+fmt.Sprintf(format, args...))
	exitProcess(1)
}

// abbrevHex mirrors the certificate package's short reference: both ends are
// kept so two keys that differ at the tail stay distinguishable.
func abbrevHex(s string, n int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) <= n {
		return s
	}
	half := n / 2
	if half < 4 {
		half = 4
	}
	return s[:half] + "…" + s[len(s)-half:]
}

// verifyVCExport checks the credential's eddsa-jcs-2022 proof against the
// issuer key it carries, and pins that key when a trust store is configured.
func verifyVCExport(path string, data []byte, store *attest.TrustStore, requireAnchor, quiet bool) {
	var vc certificate.W3CVC
	if err := json.Unmarshal(data, &vc); err != nil {
		exportInvalid("credential is not valid JSON: %v", err)
	}
	inner, ok := vc.CredentialSubject["siftCertificate"].(map[string]any)
	if !ok {
		exportInvalid("credential carries no siftCertificate block")
	}
	pubHex, _ := inner["publicKey"].(string)
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		exportInvalid("credential issuer key is not a 32-byte Ed25519 key")
	}
	if store != nil && requireAnchor {
		if _, ok := store.LookupAt(strings.ToLower(strings.TrimSpace(pubHex)), time.Now().UTC()); !ok {
			exportInvalid("the credential issuer %s is not pinned in the trust store", abbrevHex(pubHex, 16))
		}
	}
	if err := certificate.VerifyW3CVC(vc, pub); err != nil {
		exportInvalid("%v", err)
	}
	// The issuer identity must name the key that signed the proof, so a
	// swapped key cannot hide behind a stale issuer label.
	want := "urn:sift:issuer:" + abbrevHex(pubHex, 16)
	if vc.Proof == nil || vc.Issuer != want || vc.Proof.VerificationMethod != want+"#ed25519" {
		exportInvalid("credential issuer %q does not match the proof key %s", vc.Issuer, want)
	}
	fmt.Printf("VALID — W3C Verifiable Credential 2.0 (%s proof)\n", vc.Proof.Cryptosuite)
	if !quiet {
		fmt.Printf("  id:        %s\n", vc.ID)
		fmt.Printf("  subject:   %v\n", vc.CredentialSubject["target"])
		fmt.Printf("  issuer:    %s\n", vc.Issuer)
		fmt.Printf("  valid:     %s → %s\n", vc.ValidFrom, vc.ValidUntil)
	}
}

// verifyX509Export checks the carrier certificate's self-signature and its
// Sift attestation extension, and pins the embedded issuer key when a trust
// store is configured.
func verifyX509Export(path string, data []byte, store *attest.TrustStore, requireAnchor, quiet bool) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		exportInvalid("no PEM certificate block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		exportInvalid("the carrier does not parse as X.509: %v", err)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		exportInvalid("the carrier's self-signature does not verify: %v", err)
	}
	att, err := certificate.ReadX509Attestation(data)
	if err != nil {
		exportInvalid("%v", err)
	}
	if att.Format != "sift-attestation/v1" {
		exportInvalid("unknown attestation format %q", att.Format)
	}
	if len(att.Signature) != 2*ed25519.SignatureSize || len(att.IssuerKey) != 2*ed25519.PublicKeySize {
		exportInvalid("the attestation's signature or issuer key is malformed")
	}
	if store != nil && requireAnchor {
		if _, ok := store.LookupAt(strings.ToLower(att.IssuerKey), time.Now().UTC()); !ok {
			exportInvalid("the attestation issuer %s is not pinned in the trust store", abbrevHex(att.IssuerKey, 16))
		}
	}
	fmt.Println("VALID — X.509 attestation carrier (RFC 5280, Sift OID 1.3.6.1.4.1.99999.1)")
	if !quiet {
		fmt.Printf("  subject:   %s\n", cert.Subject.CommonName)
		fmt.Printf("  serial:    %s\n", att.SerialNumber)
		fmt.Printf("  cert id:   %s (%s)\n", att.CertificateID, att.Version)
		fmt.Printf("  issuer:    %s\n", abbrevHex(att.IssuerKey, 16))
		fmt.Printf("  valid:     %s → %s\n", att.NotBefore, att.NotAfter)
	}
}
