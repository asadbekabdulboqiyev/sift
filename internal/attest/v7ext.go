package attest

// v7ext.go - ss-cert/v7-pqc and ss-cert/v7-zk: layered extensions of the v7
// selective-disclosure bundle.
//
// A v7 bundle is signed with Ed25519 only. These envelopes keep the v7 bundle
// untouched and add:
//
//   - pqc: a hybrid post-quantum signature (Ed25519 + ML-DSA-65 + SLH-DSA,
//     internal/crypto/pqc) over the same canonical header v7 already signs, so
//     the evidence stays authentic if any single scheme is later broken;
//   - zk:  a "Redacted ZK-Audit Proof" (internal/crypto/zkp) bound to the same
//     header digest: it proves bounds over committed values without revealing
//     the values themselves.
//
// The inner bundle is always verified with VerifyRedacted first. The outer
// layers are additional evidence, never a replacement: a verifier that only
// understands v7 still accepts the bundle.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/crypto/pqc"
	"github.com/asadbekabdulboqiyev/sift/internal/crypto/zkp"
)

const (
	// PQCV7Format is the ss-cert/v7-pqc document tag.
	PQCV7Format = "ss-cert/v7-pqc"
	// ZKV7Format is the ss-cert/v7-zk document tag (ZK proof without PQC).
	ZKV7Format = "ss-cert/v7-zk"
)

// PQCAttestation is the hybrid post-quantum seal over the v7 signed header.
// The signature covers RedactedMessage(bundle), exactly like the Ed25519 one,
// additionally domain-separated by pqc.DomainPrefix.
type PQCAttestation struct {
	PublicKey string `json:"public_key"` // hex pqc public-key envelope
	Signature string `json:"signature"`  // hex pqc signature envelope
	SignedAt  string `json:"signed_at"`  // RFC 3339 UTC
}

// ZKAttestation is the redacted ZK-audit proof bound to the v7 header digest.
type ZKAttestation struct {
	Proof zkp.RedactedProof `json:"proof"`
}

// SealedV7 is the envelope written when --pqc and/or --zk-redact is requested.
// Bundle is kept as an ordinary value so the document round-trips through the
// same parser as a plain v7 proof.
type SealedV7 struct {
	Format string          `json:"format"`
	Bundle RedactedBundle  `json:"bundle"`
	PQC    *PQCAttestation `json:"pqc,omitempty"`
	ZK     *ZKAttestation  `json:"zk,omitempty"`
}

// HeaderDigest is the fixed-size digest of the v7 signed header. The ZK layer
// binds to it so a proof cannot be transplanted onto another bundle.
func HeaderDigest(b *RedactedBundle) []byte {
	sum := sha256.Sum256(RedactedMessage(b))
	return sum[:]
}

// ShortKeyID is a short, human-checkable fingerprint of a marshaled public key.
func ShortKeyID(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// SealV7 computes the hybrid PQC signature over the v7 header. The caller
// keeps the private key set; only the public key and the signature travel.
func SealV7(b *RedactedBundle, priv *pqc.PrivateKeySet, signedAt time.Time) (*PQCAttestation, error) {
	if b == nil {
		return nil, errors.New("attest: nil bundle in PQC seal")
	}
	if priv == nil {
		return nil, errors.New("attest: PQC seal needs a private key set")
	}
	pub := priv.Public()
	if pub == nil {
		return nil, errors.New("attest: PQC public key is unavailable")
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	sig, err := pqc.Sign(nil, priv, RedactedMessage(b))
	if err != nil {
		return nil, err
	}
	sigRaw, err := sig.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &PQCAttestation{
		PublicKey: hex.EncodeToString(pubRaw),
		Signature: hex.EncodeToString(sigRaw),
		SignedAt:  signedAt.UTC().Format(time.RFC3339),
	}, nil
}

// VerifyV7PQC checks the hybrid PQC seal against the v7 header.
func VerifyV7PQC(b *RedactedBundle, att *PQCAttestation) error {
	if b == nil || att == nil {
		return errors.New("attest: PQC seal and bundle are required")
	}
	if _, err := time.Parse(time.RFC3339, att.SignedAt); err != nil {
		return fmt.Errorf("attest: pqc signed_at is not RFC 3339: %w", err)
	}
	pubRaw, err := hex.DecodeString(att.PublicKey)
	if err != nil {
		return fmt.Errorf("attest: pqc public_key is not hex: %w", err)
	}
	var pub pqc.PublicKey
	if err := pub.UnmarshalBinary(pubRaw); err != nil {
		return err
	}
	sigRaw, err := hex.DecodeString(att.Signature)
	if err != nil {
		return fmt.Errorf("attest: pqc signature is not hex: %w", err)
	}
	var sig pqc.Signature
	if err := sig.UnmarshalBinary(sigRaw); err != nil {
		return err
	}
	return pqc.Verify(&pub, RedactedMessage(b), &sig)
}

// BuildZK commits the given claims and proves them, binding the transcript to
// the v7 header digest. Values and blindings never leave this process.
func BuildZK(b *RedactedBundle, claims []zkp.Claim, rnd io.Reader) (*zkp.RedactedProof, error) {
	if b == nil {
		return nil, errors.New("attest: nil bundle in ZK proof")
	}
	if len(claims) == 0 {
		return nil, errors.New("attest: ZK proof needs at least one claim")
	}
	if rnd == nil {
		return nil, errors.New("attest: ZK proof needs a randomness source")
	}
	return zkp.ProveRedacted(zkp.Statement{DocDigest: HeaderDigest(b), Claims: claims}, rnd)
}

// VerifyV7ZK checks the ZK-audit proof, including its binding to this bundle.
func VerifyV7ZK(b *RedactedBundle, att *ZKAttestation) error {
	if b == nil || att == nil {
		return errors.New("attest: ZK proof and bundle are required")
	}
	if string(att.Proof.Statement.DocDigest) != string(HeaderDigest(b)) {
		return errors.New("attest: ZK proof is bound to another document")
	}
	return zkp.VerifyRedacted(&att.Proof)
}

// Verify checks the envelope in full: format tag, the inner v7 bundle, and
// every optional layer that is present.
func (s *SealedV7) Verify() error {
	if s == nil {
		return errors.New("attest: nil sealed v7 document")
	}
	if err := VerifyRedacted(&s.Bundle); err != nil {
		return err
	}
	switch s.Format {
	case PQCV7Format:
		if s.PQC == nil {
			return errors.New("attest: ss-cert/v7-pqc without a pqc seal")
		}
	case ZKV7Format:
		if s.ZK == nil {
			return errors.New("attest: ss-cert/v7-zk without a zk proof")
		}
		if s.PQC != nil {
			return errors.New("attest: ss-cert/v7-zk cannot carry a pqc seal")
		}
	default:
		return fmt.Errorf("attest: format %q is not a sealed v7 document", s.Format)
	}
	if s.PQC != nil {
		if err := VerifyV7PQC(&s.Bundle, s.PQC); err != nil {
			return err
		}
	}
	if s.ZK != nil {
		if err := VerifyV7ZK(&s.Bundle, s.ZK); err != nil {
			return err
		}
	}
	return nil
}

// IsSealedV7 reports whether raw JSON is an ss-cert/v7-pqc or ss-cert/v7-zk
// document, so a CLI can route it before the plain v7 parser.
func IsSealedV7(raw []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return false
	}
	return head.Format == PQCV7Format || head.Format == ZKV7Format
}

// FormatFor picks the envelope tag from the layers actually present.
func FormatFor(hasPQC, hasZK bool) string {
	if hasPQC {
		return PQCV7Format
	}
	if hasZK {
		return ZKV7Format
	}
	return RedactedFormat
}
