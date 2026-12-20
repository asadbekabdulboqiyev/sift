package certificate

// cosign.go - dual-officer co-signing.
//
// A co-signature is a second security officer's Ed25519 approval of an
// already-issued certificate. It signs the same canonical payload as the
// primary signature and lives outside it (like the other post-signing proofs:
// transparency, revocation, issuer statement), so appending one never
// invalidates the primary seal. Verification is strict: the co-signer must be
// a distinct key from the primary signer, no key may co-sign twice, and the
// signature must cover this exact certificate.

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// Cosignature is one officer's cryptographic approval of a certificate.
type Cosignature struct {
	// Officer is the human label of the co-signer.
	Officer string `json:"officer"`
	// PublicKey is the hex Ed25519 public key of the co-signer.
	PublicKey string `json:"public_key"`
	// SignedAt is the RFC 3339 timestamp of the co-signature.
	SignedAt string `json:"signed_at"`
	// Signature is the hex Ed25519 signature over SignedPayload(certificate).
	Signature string `json:"signature"`
}

// Cosign appends officer's Ed25519 co-signature to c over the certificate's
// canonical signed payload. An empty signedAt defaults to now (UTC).
func Cosign(kp *attest.Keypair, c *Certificate, officer, signedAt string) error {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("certificate: cosign requires a valid Ed25519 private key")
	}
	if c == nil {
		return fmt.Errorf("certificate: cosign of a nil certificate")
	}
	officer = strings.TrimSpace(officer)
	if officer == "" {
		return fmt.Errorf("certificate: cosign requires an officer name")
	}
	payload, err := SignedPayload(c)
	if err != nil {
		return err
	}
	if strings.TrimSpace(signedAt) == "" {
		signedAt = time.Now().UTC().Format(time.RFC3339)
	}
	c.Cosignatures = append(c.Cosignatures, Cosignature{
		Officer:   officer,
		PublicKey: hex.EncodeToString(kp.Public),
		SignedAt:  signedAt,
		Signature: hex.EncodeToString(ed25519.Sign(kp.Private, payload)),
	})
	return nil
}

// verifyCosignatures checks every attached co-signature. It is a no-op for a
// certificate without any, so every previously issued certificate verifies
// unchanged.
func verifyCosignatures(c *Certificate) error {
	if len(c.Cosignatures) == 0 {
		return nil
	}
	payload, err := SignedPayload(c)
	if err != nil {
		return err
	}
	seen := make(map[string]string, len(c.Cosignatures))
	for i, cs := range c.Cosignatures {
		if strings.TrimSpace(cs.Officer) == "" {
			return fmt.Errorf("certificate: cosignature[%d]: officer is empty", i)
		}
		pub, err := hex.DecodeString(strings.TrimSpace(cs.PublicKey))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("certificate: cosignature[%d] (%s): malformed public key", i, cs.Officer)
		}
		sig, err := hex.DecodeString(strings.TrimSpace(cs.Signature))
		if err != nil || len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("certificate: cosignature[%d] (%s): malformed signature", i, cs.Officer)
		}
		if cs.PublicKey == c.PublicKey {
			return fmt.Errorf("certificate: cosignature[%d]: the primary signer cannot co-sign its own certificate", i)
		}
		if prev, ok := seen[cs.PublicKey]; ok {
			return fmt.Errorf("certificate: cosignature[%d] (%s): the key already co-signed as %q", i, cs.Officer, prev)
		}
		seen[cs.PublicKey] = cs.Officer
		if !ed25519.Verify(pub, payload, sig) {
			return fmt.Errorf("certificate: cosignature[%d] (%s): invalid signature over this certificate", i, cs.Officer)
		}
	}
	return nil
}

// CosignatureVerified reports whether one attached co-signature is a valid
// approval of this certificate: a well-formed Ed25519 signature by a key that
// is not the primary signer's. The renderer prints this as the row status.
func CosignatureVerified(c *Certificate, cs Cosignature) bool {
	if c == nil {
		return false
	}
	pub, err := hex.DecodeString(strings.TrimSpace(cs.PublicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(strings.TrimSpace(cs.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	if cs.PublicKey == c.PublicKey {
		return false
	}
	payload, err := SignedPayload(c)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, payload, sig)
}
