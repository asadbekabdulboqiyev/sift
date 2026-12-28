package certificate

// evidence_bundle.go - the self-verifying evidence bundle.
//
// One zip an auditor can check offline: the signed certificate (JSON), its
// printed A4 sheet (PDF, PKCS#7 sealed), the W3C credential, the X.509
// attestation, the issuer's trust anchor, a revocation/expiry snapshot, and a
// one-command verify.sh. The bundle never contains a private key.

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
)

// Lifecycle badges. EXPIRING SOON is the imminent-expiry warning window;
// REVOKED always wins over expiry (a revoked certificate is dead even when
// its date has not passed yet).
const (
	LifecycleValid        = "VALID"
	LifecycleExpiringSoon = "EXPIRING SOON"
	LifecycleExpired      = "EXPIRED"
	LifecycleRevoked      = "REVOKED"

	// ExpiringSoonWindow is the warning window for the EXPIRING SOON badge.
	ExpiringSoonWindow = 7 * 24 * time.Hour
)

// Lifecycle is the display status of one certificate at an instant.
type Lifecycle struct {
	Badge     string `json:"badge"`
	ExpiresAt string `json:"expires_at,omitempty"`
	DaysLeft  int    `json:"days_left,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// LifecycleAt derives the badge from signed evidence only: an attached
// revocation statement, the institutional validity window (ss-cert/v6) or the
// signed validity period. An unparsable period yields VALID rather than an
// invented expiry.
func (c Certificate) LifecycleAt(now time.Time) Lifecycle {
	lc := Lifecycle{Badge: LifecycleValid}
	var expires time.Time
	if c.Institutional != nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(c.Institutional.NotAfter)); err == nil {
			expires = t
		}
	}
	if expires.IsZero() {
		if t, err := c.ValidityEndsAt(); err == nil {
			expires = t
		}
	}
	if !expires.IsZero() {
		lc.ExpiresAt = expires.UTC().Format(time.RFC3339)
		left := expires.Sub(now)
		if left <= 0 {
			lc.Badge = LifecycleExpired
		} else {
			lc.DaysLeft = int((left + 24*time.Hour - 1) / (24 * time.Hour)) // ceil: <1 day still shows 1
			if left <= ExpiringSoonWindow {
				lc.Badge = LifecycleExpiringSoon
			}
		}
	}
	if c.Revocation != nil {
		lc.Badge = LifecycleRevoked
		lc.Revoked = true
	}
	return lc
}

// Describe renders the badge with its supporting numbers for a terminal or a
// text file.
func (lc Lifecycle) Describe() string {
	switch lc.Badge {
	case LifecycleExpiringSoon:
		return fmt.Sprintf("%s (%d days left, expires %s)", lc.Badge, lc.DaysLeft, lc.ExpiresAt)
	case LifecycleExpired:
		return fmt.Sprintf("%s (expired %s)", lc.Badge, lc.ExpiresAt)
	case LifecycleRevoked:
		if lc.ExpiresAt != "" {
			return fmt.Sprintf("%s (was valid until %s)", lc.Badge, lc.ExpiresAt)
		}
		return lc.Badge
	default:
		if lc.ExpiresAt != "" {
			return fmt.Sprintf("%s (expires %s)", lc.Badge, lc.ExpiresAt)
		}
		return lc.Badge
	}
}

// TrustAnchorPEM returns the issuer's Ed25519 public key as a PKIX PEM block:
// the pin an auditor compares with their own copy.
func TrustAnchorPEM(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, errors.New("certificate: trust anchor needs a certificate")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(c.PublicKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("certificate: public_key is not an Ed25519 public key")
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
	if err != nil {
		return nil, fmt.Errorf("certificate: marshal trust anchor: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// CRLEntry is one certificate's revocation state.
type CRLEntry struct {
	CertificateID    string `json:"certificate_id"`
	Status           string `json:"status"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	RevocationReason string `json:"revocation_reason,omitempty"`
}

// CRLSnapshot is the machine-readable revocation/expiry state shipped in the
// bundle, so an auditor can assert "not revoked as of <time>" offline.
type CRLSnapshot struct {
	Version       string     `json:"version"`
	GeneratedAt   string     `json:"generated_at"`
	CertificateID string     `json:"certificate_id"`
	SerialNumber  string     `json:"serial_number,omitempty"`
	Issuer        string     `json:"issuer,omitempty"`
	Status        string     `json:"status"`
	ExpiresAt     string     `json:"expires_at,omitempty"`
	Entries       []CRLEntry `json:"entries"`
}

// CRLSnapshotAt builds the snapshot. status overrides the lifecycle badge
// when the caller has a registry verdict (the dashboard knows more than the
// file does); revokedAt and reason come from the registry's revocation store.
func CRLSnapshotAt(c *Certificate, now time.Time, status, revokedAt, reason string) CRLSnapshot {
	lc := c.LifecycleAt(now)
	// The registry speaks lowercase ("expiring"); the bundle speaks the badge
	// vocabulary. Normalize so the snapshot never says a bare "EXPIRING".
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "":
	case "expiring", "expiring_soon", "expiring soon":
		lc.Badge = LifecycleExpiringSoon
	case "revoked":
		lc.Badge = LifecycleRevoked
	case "expired":
		lc.Badge = LifecycleExpired
	case "active", "valid":
		lc.Badge = LifecycleValid
	default:
		lc.Badge = strings.ToUpper(strings.TrimSpace(status))
	}
	if c.Revocation != nil {
		if revokedAt == "" {
			revokedAt = c.Revocation.Statement.RevokedAt
		}
		if reason == "" {
			reason = c.Revocation.Statement.Reason
		}
	}
	snap := CRLSnapshot{
		Version:       "sift.crl-snapshot/v1",
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		CertificateID: c.CertificateID,
		Issuer:        c.Assessment.Issuer,
		Status:        lc.Badge,
		ExpiresAt:     lc.ExpiresAt,
	}
	if c.Institutional != nil {
		snap.SerialNumber = c.Institutional.SerialNumber
	}
	snap.Entries = []CRLEntry{{
		CertificateID:    c.CertificateID,
		Status:           lc.Badge,
		ExpiresAt:        lc.ExpiresAt,
		RevokedAt:        revokedAt,
		RevocationReason: reason,
	}}
	return snap
}

// EvidenceBundleInput is everything the self-verifying zip carries.
type EvidenceBundleInput struct {
	Certificate *Certificate
	PDF         []byte
	VCJSON      []byte
	X509PEM     []byte
	// Status, RevokedAt and Reason are the registry's view when the caller
	// has one (the dashboard); empty means "derive from the certificate".
	Status    string
	RevokedAt string
	Reason    string
	Now       time.Time
}

// evidenceMemberNames are the exact members every bundle carries.
var evidenceMemberNames = []string{
	"cert.pdf", "cert.json", "cert-vc.json", "cert-x509.pem",
	"trust-anchor.pub", "crl-snapshot.json", "VERIFY_INSTRUCTIONS.txt", "verify.sh",
}

// EvidenceMemberNames returns the bundle's fixed contents.
func EvidenceMemberNames() []string {
	out := make([]string, len(evidenceMemberNames))
	copy(out, evidenceMemberNames)
	return out
}

// BuildEvidenceBundle writes the self-verifying zip.
func BuildEvidenceBundle(in EvidenceBundleInput) ([]byte, error) {
	if in.Certificate == nil {
		return nil, errors.New("certificate: evidence bundle needs a certificate")
	}
	for _, req := range []struct {
		name string
		data []byte
	}{
		{"PDF", in.PDF}, {"W3C credential", in.VCJSON}, {"X.509 attestation", in.X509PEM},
	} {
		if len(req.data) == 0 {
			return nil, fmt.Errorf("certificate: evidence bundle needs the %s", req.name)
		}
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	anchor, err := TrustAnchorPEM(in.Certificate)
	if err != nil {
		return nil, err
	}
	certJSON, err := json.MarshalIndent(in.Certificate, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("certificate: encode certificate: %w", err)
	}
	snapJSON, err := json.MarshalIndent(CRLSnapshotAt(in.Certificate, now, in.Status, in.RevokedAt, in.Reason), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("certificate: encode CRL snapshot: %w", err)
	}

	members := []struct {
		name string
		data []byte
		mode fs.FileMode
	}{
		{"cert.pdf", in.PDF, 0o644},
		{"cert.json", certJSON, 0o644},
		{"cert-vc.json", in.VCJSON, 0o644},
		{"cert-x509.pem", in.X509PEM, 0o644},
		{"trust-anchor.pub", anchor, 0o644},
		{"crl-snapshot.json", snapJSON, 0o644},
		{"VERIFY_INSTRUCTIONS.txt", []byte(VerifyInstructions(in.Certificate)), 0o644},
		{"verify.sh", []byte(VerifyScript()), 0o755},
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate}
		h.SetMode(m.mode)
		f, err := zw.CreateHeader(h)
		if err != nil {
			return nil, fmt.Errorf("certificate: write %s: %w", m.name, err)
		}
		if _, err := f.Write(m.data); err != nil {
			return nil, fmt.Errorf("certificate: write %s: %w", m.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("certificate: close evidence bundle: %w", err)
	}
	return buf.Bytes(), nil
}

// VerifyScript is the one-command offline verifier shipped in the bundle.
func VerifyScript() string {
	return `#!/bin/sh
# Offline verification of this Sift evidence bundle.
# Needs the Sift CLI on PATH; needs no network access.
set -eu
cd "$(dirname "$0")"

if ! command -v sift >/dev/null 2>&1; then
  echo "sift CLI not found on PATH. Install Sift, then re-run ./verify.sh" >&2
  exit 1
fi

echo "== certificate (ss-cert signed JSON) =="
sift verify cert.json
echo "== W3C Verifiable Credential =="
sift verify cert-vc.json
echo "== X.509 attestation =="
sift verify cert-x509.pem
echo "== A4 printed certificate (PKCS#7 seal) =="
sift verify cert.pdf

echo
echo "== trust anchor (pin this against your copy) =="
cat trust-anchor.pub
echo "== revocation/expiry snapshot =="
cat crl-snapshot.json
echo
echo "All artifacts verified."
`
}

// VerifyInstructions is the human-readable guide shipped in the bundle.
func VerifyInstructions(c *Certificate) string {
	var b strings.Builder
	b.WriteString("Sift Evidence Bundle - offline verification instructions\n")
	b.WriteString("=========================================================\n\n")
	if c != nil {
		fmt.Fprintf(&b, "Certificate : %s\n", c.CertificateID)
		if c.Institutional != nil && c.Institutional.SerialNumber != "" {
			fmt.Fprintf(&b, "Serial      : %s\n", c.Institutional.SerialNumber)
		}
		fmt.Fprintf(&b, "Issuer      : %s\n", c.Assessment.Issuer)
		fmt.Fprintf(&b, "Target      : %s\n", c.Assessment.Target)
		fmt.Fprintf(&b, "Signed at   : %s\n", c.SignedAt)
		fmt.Fprintf(&b, "Lifecycle   : %s\n", c.LifecycleAt(time.Now()).Describe())
	}
	b.WriteString(`
Contents
--------
  cert.pdf                A4 printed certificate with the PKCS#7 seal
  cert.json               signed certificate JSON (the source of truth)
  cert-vc.json            W3C Verifiable Credential 2.0 export
  cert-x509.pem           RFC 5280 X.509 attestation (Sift OID extension)
  trust-anchor.pub        PEM Ed25519 public key of the issuer (the pin)
  crl-snapshot.json       revocation/expiry snapshot at export time
  verify.sh               one-command offline verification
  VERIFY_INSTRUCTIONS.txt this file

One command
-----------
  ./verify.sh

Manual
------
  sift verify cert.json       # signature, document hash, envelope identity
  sift verify cert-vc.json    # W3C credential
  sift verify cert-x509.pem   # X.509 attestation
  sift verify cert.pdf        # printed sheet + PKCS#7 seal

No network access is required: the certificate carries its own key and
signature. Compare trust-anchor.pub with your pinned copy of the issuer key.
A REVOKED or EXPIRING SOON lifecycle in crl-snapshot.json is a warning, not a
seal failure: the signature check still decides validity.
`)
	return b.String()
}
