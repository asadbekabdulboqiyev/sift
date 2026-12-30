package main

// cmd_verify_auto.go - `sift verify <file>`: detect the format and verify it.
//
// One command, five formats: ss-cert certificate JSON (any version), printed
// certificate PDF, W3C Verifiable Credential, X.509 PEM attestation and the
// hash-chained audit log (JSON lines). The vpmp evidence bundle keeps its
// existing --bundle path (a bare bundle.json is routed there).

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// verifySummary is the crisp bullet block every format prints.
type verifySummary struct {
	file        string
	format      string
	valid       bool
	reason      string
	serial      string
	grade       string
	signer      string
	compliance  string
	fingerprint string
	detail      string
	lifecycle   string
	signature   string
	issuerTrust string
	hint        string
}

func (s verifySummary) print() {
	verdict := "VALID"
	if !s.valid {
		verdict = "INVALID / TAMPERED"
	}
	fmt.Printf("  file        %s\n", s.file)
	fmt.Printf("  format      %s\n", s.format)
	fmt.Printf("  verdict     %s\n", verdict)
	if s.signature != "" {
		fmt.Printf("  signature   %s\n", s.signature)
	}
	if s.issuerTrust != "" {
		fmt.Printf("  issuer      %s\n", s.issuerTrust)
	}
	if s.serial != "" {
		fmt.Printf("  serial      %s\n", s.serial)
	}
	if s.grade != "" {
		fmt.Printf("  grade       %s\n", s.grade)
	}
	if s.signer != "" {
		fmt.Printf("  signer      %s\n", s.signer)
	}
	if s.compliance != "" {
		fmt.Printf("  compliance  %s\n", s.compliance)
	}
	if s.fingerprint != "" {
		fmt.Printf("  fingerprint %s\n", s.fingerprint)
	}
	if s.detail != "" {
		fmt.Printf("  detail      %s\n", s.detail)
	}
	if s.lifecycle != "" {
		fmt.Printf("  lifecycle   %s\n", s.lifecycle)
	}
	if s.reason != "" {
		fmt.Printf("  reason      %s\n", s.reason)
	}
	if s.hint != "" {
		fmt.Printf("  hint        %s\n", s.hint)
	}
}

// shortKey renders a hex key as first 16 hex chars plus an ellipsis.
func shortKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	if len(k) <= 16 {
		return k
	}
	return k[:16] + "…"
}

// complianceLine counts the institutional matrix verdicts.
func complianceLine(c *certificate.Certificate) string {
	if c == nil || c.Institutional == nil || len(c.Institutional.ComplianceMatrix) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, ctl := range c.Institutional.ComplianceMatrix {
		counts[strings.ToUpper(strings.TrimSpace(ctl.Status))]++
	}
	return fmt.Sprintf("%d PASS / %d FAIL / %d NOT_TESTED",
		counts["PASS"], counts["FAIL"], counts["NOT_TESTED"])
}

// certSummary fills the shared fields from a parsed certificate.
func certSummary(path string, format string, c *certificate.Certificate, err error, trustStorePath string, anchorRequired bool) verifySummary {
	s := verifySummary{file: path, format: format}
	if c != nil {
		s.signer = shortKey(c.PublicKey)
		s.serial = c.CertificateID
		if c.Institutional != nil {
			if c.Institutional.SerialNumber != "" {
				s.serial = c.Institutional.SerialNumber
			}
			s.grade = c.Institutional.AssuranceGrade
		} else {
			s.grade = c.Assessment.Grade
		}
		s.compliance = complianceLine(c)
		// The lifecycle badge is a warning, never a verdict change: an
		// expired or revoked certificate is still cryptographically valid
		// evidence, and the seal check above decides validity.
		if lc := c.LifecycleAt(time.Now()); lc.Badge != certificate.LifecycleValid {
			s.lifecycle = lc.Describe()
		}
	}
	if err != nil {
		s.reason = err.Error()
		s.signature = "INVALID / TAMPERED"
		s.issuerTrust = "NOT EVALUATED (signature invalid)"
	} else {
		s.valid = true
		s.signature = "VALID"
		s.issuerTrust, s.hint = certIssuerTrustStatus(c, trustStorePath, anchorRequired)
		if anchorRequired && !strings.HasPrefix(s.issuerTrust, "PINNED") {
			s.valid = false
			s.reason = "signature is valid but signer is not pinned in trust store (use --allow-unpinned to override)"
		}
	}
	return s
}

func certIssuerTrustStatus(c *certificate.Certificate, trustStorePath string, anchorRequired bool) (string, string) {
	if c == nil || strings.TrimSpace(c.PublicKey) == "" {
		return "MISSING (no signer key)", ""
	}
	storePath := strings.TrimSpace(trustStorePath)
	if storePath == "" {
		storePath = defaultTrustStorePath()
	}
	store, err := attest.LoadTrustStore(storePath)
	if err != nil {
		if _, statErr := os.Stat(storePath); statErr != nil {
			return "UNPINNED (local self-signed)", "Pin issuer: sift trust add --key <issuer.pub> (or --trust-store <path>)"
		}
		return "UNPINNED (trust store unreadable)", "Check trust store: " + storePath
	}
	at := time.Now()
	if ts, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(c.SignedAt)); parseErr == nil {
		at = ts
	}
	if entry, ok := store.LookupAt(strings.ToLower(strings.TrimSpace(c.PublicKey)), at); ok {
		label := strings.TrimSpace(entry.Label)
		if label == "" {
			label = "pinned"
		}
		return "PINNED (" + label + ")", ""
	}
	return "UNPINNED (local self-signed)", "Pin issuer: sift trust add --key <issuer.pub> (or --trust-store <path>)"
}

// autoVerify is the entry point: sniff the bytes, dispatch, and exit non-zero
// on an invalid document.
func autoVerify(path string, expectKey, crlPath, trustStorePath string, anchorRequired bool) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-selected file
	if err != nil {
		fatal(fmt.Errorf("verify: read %s: %w", path, err))
	}
	trim := bytes.TrimSpace(raw)
	var sum verifySummary
	switch {
	case bytes.HasPrefix(trim, []byte("%PDF")):
		sum = autoVerifyPDF(path, raw, crlPath, trustStorePath, anchorRequired)
	case bytes.HasPrefix(trim, []byte("-----BEGIN")):
		sum = autoVerifyPEM(path, raw)
	case looksJSONLines(trim):
		sum = autoVerifyAuditLog(path)
	case json.Valid(trim):
		sum = autoVerifyJSON(path, trim, expectKey, crlPath, trustStorePath, anchorRequired)
		if sum.format == "" {
			// A vpmp evidence bundle: hand off to the established verifier.
			// Keep argv[0]: cmdVerify parses os.Args[2:], so dropping the
			// program name made "--bundle" the positional file and sent the
			// command back into auto-detection (unbounded recursion).
			os.Args = []string{os.Args[0], "verify", "--bundle", path}
			cmdVerify()
			return
		}
	default:
		sum = verifySummary{file: path, format: "unknown", reason: "not a PDF, PEM, JSON certificate/VC or JSON-lines audit log"}
	}
	sum.print()
	if !sum.valid {
		exitProcess(1)
	}
}

// looksJSONLines reports a multi-line JSON-lines document (the audit log).
func looksJSONLines(trim []byte) bool {
	lines := bytes.Split(trim, []byte("\n"))
	n := 0
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return false
		}
		n++
	}
	return n > 1
}

func autoVerifyPDF(path string, raw []byte, crlPath, trustStorePath string, anchorRequired bool) verifySummary {
	res, err := certificate.VerifyPDF(raw, nil, false)
	s := verifySummary{file: path, format: "ss-cert printed certificate (PDF)"}
	if err != nil {
		s.reason = err.Error()
		return s
	}
	if res == nil || res.Certificate == nil {
		s.reason = "the PDF carries no embedded certificate"
		return s
	}
	inner := certSummary(path, s.format, res.Certificate, nil, trustStorePath, anchorRequired)
	inner.detail = fmt.Sprintf("rendered page matches the seal: %v", res.RenderedMatch)
	inner = applyCRL(inner, res.Certificate, crlPath)
	return inner
}

func autoVerifyPEM(path string, raw []byte) verifySummary {
	s := verifySummary{file: path, format: "X.509 attestation (PEM)"}
	block, _ := pem.Decode(raw)
	if block == nil {
		s.reason = "no PEM block"
		return s
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		s.reason = err.Error()
		return s
	}
	s.serial = crt.SerialNumber.String()
	s.signer = crt.Subject.CommonName
	digest := sha256.Sum256(block.Bytes)
	s.fingerprint = "sha256:" + strings.ToLower(hex.EncodeToString(digest[:])[:16]) + "…"
	now := time.Now()
	switch {
	case now.Before(crt.NotBefore):
		s.reason = "the certificate is not valid yet (notBefore " + crt.NotBefore.UTC().Format(time.RFC3339) + ")"
	case now.After(crt.NotAfter):
		s.reason = "the certificate is expired (notAfter " + crt.NotAfter.UTC().Format(time.RFC3339) + ")"
	default:
		s.valid = true
		s.detail = fmt.Sprintf("valid %s .. %s (self-signed attestation: no trust anchor was checked)",
			crt.NotBefore.UTC().Format(time.RFC3339), crt.NotAfter.UTC().Format(time.RFC3339))
	}
	return s
}

func autoVerifyAuditLog(path string) verifySummary {
	s := verifySummary{file: path, format: "hash-chained audit log (JSON lines)"}
	n, err := authz.Verify(path)
	if err != nil {
		s.reason = err.Error()
		return s
	}
	s.valid = true
	s.detail = fmt.Sprintf("%d entries, every hash links to its predecessor", n)
	return s
}

func autoVerifyJSON(path string, raw []byte, expectKey, crlPath, trustStorePath string, anchorRequired bool) verifySummary {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return verifySummary{file: path, format: "JSON", reason: err.Error()}
	}
	// ss-cert certificate (any version).
	if _, hasAssessment := probe["assessment"]; hasAssessment {
		if _, hasSignature := probe["signature"]; hasSignature {
			c, err := certificate.VerifyBytes(raw)
			format := "ss-cert certificate (JSON)"
			if c != nil && c.Version != "" {
				format = "ss-cert certificate (" + c.Version + ")"
			}
			sum := certSummary(path, format, c, err, trustStorePath, anchorRequired)
			return applyCRL(sum, c, crlPath)
		}
	}
	// W3C Verifiable Credential.
	if _, hasContext := probe["@context"]; hasContext {
		return autoVerifyVC(path, raw, expectKey)
	}
	// vpmp evidence bundle: leave the format empty so the caller routes it.
	// The documented discriminator is the "format" member (vpmp/v1); the
	// manifest/schema_version keys are older shapes kept for compatibility.
	if _, hasManifest := probe["manifest"]; hasManifest {
		return verifySummary{}
	}
	if _, hasSchema := probe["schema_version"]; hasSchema {
		return verifySummary{}
	}
	if f, ok := probe["format"]; ok {
		var formatID string
		if json.Unmarshal(f, &formatID) == nil && strings.EqualFold(strings.TrimSpace(formatID), "vpmp/v1") {
			return verifySummary{}
		}
	}
	return verifySummary{file: path, format: "JSON", reason: "no certificate, credential or evidence bundle shape was recognized"}
}

func autoVerifyVC(path string, raw []byte, expectKey string) verifySummary {
	s := verifySummary{file: path, format: "W3C Verifiable Credential (eddsa-jcs-2022)"}
	var vc certificate.W3CVC
	if err := json.Unmarshal(raw, &vc); err != nil {
		s.reason = err.Error()
		return s
	}
	if vc.Proof == nil {
		s.reason = "the credential has no proof"
		return s
	}
	keyHex := strings.TrimSpace(expectKey)
	if keyHex == "" {
		// The proof's verificationMethod is a truncated urn id, so the only
		// full key in the document is the sealed certificate's issuer key.
		if sc, ok := vc.CredentialSubject["siftCertificate"].(map[string]any); ok {
			keyHex, _ = sc["publicKey"].(string)
		}
	}
	if keyHex == "" {
		s.reason = "the issuer key is not recoverable from the credential; pin it with --expect-key"
		return s
	}
	pub, err := hex.DecodeString(strings.TrimSpace(keyHex))
	if err != nil {
		s.reason = "malformed issuer key: " + err.Error()
		return s
	}
	if err := certificate.VerifyW3CVC(vc, pub); err != nil {
		s.reason = err.Error()
		return s
	}
	s.valid = true
	s.signer = shortKey(keyHex)
	s.serial = vc.ID
	s.detail = "issuer key was taken from the credential itself (self-asserted); pass --expect-key to pin it"
	return s
}

// applyCRL checks a certificate against an issuer-signed status list. A listed
// serial is REVOKED; an unreadable or unverifiable list fails closed because
// the check was requested and cannot be satisfied.
func applyCRL(sum verifySummary, c *certificate.Certificate, crlPath string) verifySummary {
	if c == nil || strings.TrimSpace(crlPath) == "" {
		return sum
	}
	verdict := checkCertificateStatusList(c, crlPath)
	switch {
	case verdict.Error != "":
		sum.valid = false
		sum.reason = "CRL unverified: " + verdict.Error
	case verdict.Revoked:
		sum.valid = false
		sum.reason = "REVOKED: the certificate is listed in the issuer's revocation list" +
			func() string {
				if verdict.RevokedAt != "" {
					return " (issued_at " + verdict.RevokedAt + ")"
				}
				return ""
			}()
	default:
		if sum.detail != "" {
			sum.detail += "; "
		}
		sum.detail += "not revoked as of " + verdict.StatusListIssuedAt
	}
	return sum
}
