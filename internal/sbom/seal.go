package sbom

// seal.go - PQC-sealed SBOM attestation.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
)

// Attestation is the hybrid PQC signature over an SBOM digest.
type Attestation struct {
	BOMDigest string `json:"bom_digest"`
	PublicKey string `json:"public_key,omitempty"`
	Signature string `json:"signature"`
	SignedAt  string `json:"signed_at"`
}

// Digest is the SHA-256 of the canonical JSON SBOM (struct field order is
// deterministic, so json.Marshal is the canonical form).
func (b *BOM) Digest() ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("sbom: nil SBOM")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// Seal signs the SBOM digest with the ss-cert/v7-pqc hybrid signer.
func Seal(b *BOM, priv *pqc.PrivateKeySet, signedAt time.Time) (*Attestation, error) {
	if priv == nil {
		return nil, fmt.Errorf("sbom: sealing needs a PQC private key set")
	}
	digest, err := b.Digest()
	if err != nil {
		return nil, err
	}
	sig, err := pqc.Sign(rand.Reader, priv, digest)
	if err != nil {
		return nil, err
	}
	raw, err := sig.MarshalBinary()
	if err != nil {
		return nil, err
	}
	pub, err := priv.Public().MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &Attestation{
		BOMDigest: hex.EncodeToString(digest),
		PublicKey: hex.EncodeToString(pub),
		Signature: hex.EncodeToString(raw),
		SignedAt:  signedAt.UTC().Format(time.RFC3339),
	}, nil
}

// VerifyAttestation recomputes the SBOM digest and verifies the hybrid
// signature. A one-byte SBOM edit fails both checks.
func VerifyAttestation(b *BOM, att *Attestation, pub *pqc.PublicKey) error {
	if att == nil || pub == nil {
		return fmt.Errorf("sbom: attestation and public key are required")
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return err
	}
	if att.PublicKey != hex.EncodeToString(pubRaw) {
		return fmt.Errorf("sbom: the attestation was signed by another key")
	}
	digest, err := b.Digest()
	if err != nil {
		return err
	}
	if hex.EncodeToString(digest) != att.BOMDigest {
		return fmt.Errorf("sbom: the SBOM does not match the attested digest")
	}
	raw, err := hex.DecodeString(att.Signature)
	if err != nil {
		return fmt.Errorf("sbom: signature is not hex: %w", err)
	}
	var sig pqc.Signature
	if err := sig.UnmarshalBinary(raw); err != nil {
		return err
	}
	return pqc.Verify(pub, digest, &sig)
}
