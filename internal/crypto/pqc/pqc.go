// Package pqc implements hybrid post-quantum signatures for the
// ss-cert/v7-pqc evidence format.
//
// A hybrid signature combines Ed25519, ML-DSA-65 (FIPS 204), and
// SLH-DSA-SHA2-128s (FIPS 205). Verification succeeds only when all
// three component signatures verify. The construction provides defense
// in depth: the evidence remains authentic if any single scheme
// remains unbroken.
//
// Domain separation: every signature is computed over a fixed
// domain-prefixed payload ("sift-ss-cert/v7-pqc" || 0x00 || msg) so
// signatures cannot be replayed across protocols or certificate
// versions.
package pqc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// DomainPrefix is the fixed domain-separation string bound into
	// every v7-pqc signature and verification operation.
	DomainPrefix = "sift-ss-cert/v7-pqc"

	// envelopeVersion is the binary envelope format version.
	envelopeVersion byte = 1

	// maxComponentSize caps a single marshaled component to prevent
	// memory abuse from malformed length-prefixed input. The largest
	// legitimate component here is an SLH-DSA-SHA2-128s signature
	// (7856 bytes); 64 KiB leaves generous headroom for future
	// parameter sets without permitting unbounded allocation.
	maxComponentSize = 64 * 1024

	// maxSignatureTotal caps the total size of a decoded signature
	// envelope (excluding the version byte and length prefixes).
	maxSignatureTotal = 128 * 1024
)

var (
	// ErrVerifyFailed reports that signature verification failed.
	// The message identifies the component that failed but never
	// includes key or signature material.
	ErrVerifyFailed = errors.New("pqc: signature verification failed")

	// ErrMalformed reports an invalid or unsupported encoding.
	ErrMalformed = errors.New("pqc: malformed envelope")

	// ErrInvalidKey reports a missing or invalid key component.
	ErrInvalidKey = errors.New("pqc: invalid key")
)

// PublicKey is the hybrid v7-pqc public key. The Ed25519 key is stored
// in its standard 32-byte form; the post-quantum keys are stored as
// their canonical marshaled representations.
type PublicKey struct {
	Ed25519 ed25519.PublicKey
	MLDSA65 []byte
	SLHDSA  []byte
}

// PrivateKeySet is the hybrid v7-pqc private key set. Call Destroy when
// the key set is no longer needed to zeroize private key material.
type PrivateKeySet struct {
	ed25519 ed25519.PrivateKey
	mldsa65 *mldsa65.PrivateKey
	slhdsa  slhdsa.PrivateKey
}

// Signature is a hybrid v7-pqc signature carrying one component per
// algorithm.
type Signature struct {
	Ed25519 []byte
	MLDSA65 []byte
	SLHDSA  []byte
}

// GenerateKeySet generates a fresh hybrid key set using rand as the
// entropy source. rand must be cryptographically secure.
func GenerateKeySet(r io.Reader) (*PrivateKeySet, error) {
	if r == nil {
		r = rand.Reader
	}
	_, edPriv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, fmt.Errorf("pqc: generate ed25519 key: %w", err)
	}
	_, mldsaPriv, err := mldsa65.GenerateKey(r)
	if err != nil {
		zero(edPriv)
		return nil, fmt.Errorf("pqc: generate ml-dsa-65 key: %w", err)
	}
	_, slhPriv, err := slhdsa.GenerateKey(r, slhdsa.SHA2_128s)
	if err != nil {
		zero(edPriv)
		zeroMLDSA65Private(mldsaPriv)
		return nil, fmt.Errorf("pqc: generate slh-dsa key: %w", err)
	}
	return &PrivateKeySet{
		ed25519: edPriv,
		mldsa65: mldsaPriv,
		slhdsa:  slhPriv,
	}, nil
}

// Public returns the public key corresponding to the private key set.
func (p *PrivateKeySet) Public() *PublicKey {
	if p == nil {
		return nil
	}
	if err := validatePrivateKeySet(p); err != nil {
		return nil
	}
	edPub := make([]byte, ed25519.PublicKeySize)
	copy(edPub, p.ed25519.Public().(ed25519.PublicKey))

	mldsaPubBytes := make([]byte, mldsa65.PublicKeySize)
	pub, ok := p.mldsa65.Public().(*mldsa65.PublicKey)
	if !ok {
		return nil
	}
	pub.Pack((*[mldsa65.PublicKeySize]byte)(mldsaPubBytes))

	slhPub := p.slhdsa.PublicKey()
	slhPubBytes, err := slhPub.MarshalBinary()
	if err != nil {
		// PublicKey.MarshalBinary for a valid key is not expected to fail;
		// return a key with an empty SLH-DSA component so verification
		// fails closed rather than panicking.
		slhPubBytes = nil
	}

	return &PublicKey{
		Ed25519: ed25519.PublicKey(edPub),
		MLDSA65: mldsaPubBytes,
		SLHDSA:  slhPubBytes,
	}
}

// Destroy zeroizes private key material held by the key set. The key set
// must not be used after Destroy returns.
func (p *PrivateKeySet) Destroy() {
	if p == nil {
		return
	}
	zero(p.ed25519)
	zeroMLDSA65Private(p.mldsa65)
	zeroSLHDSAPrivate(&p.slhdsa)
	p.ed25519 = nil
	p.mldsa65 = nil
}

// Sign computes a hybrid signature over msg. The signature binds to
// DomainPrefix; verification must use the same domain.
func Sign(r io.Reader, priv *PrivateKeySet, msg []byte) (*Signature, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: nil private key set", ErrInvalidKey)
	}
	if err := validatePrivateKeySet(priv); err != nil {
		return nil, err
	}
	if r == nil {
		r = rand.Reader
	}
	payload := domainSeparated(msg)

	edSig := ed25519.Sign(priv.ed25519, payload)

	mldsaSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv.mldsa65, payload, nil, true, mldsaSig); err != nil {
		zero(edSig)
		zero(mldsaSig)
		return nil, fmt.Errorf("pqc: sign ml-dsa-65: %w", err)
	}

	slhMsg := slhdsa.NewMessage(payload)
	slhSig, err := slhdsa.SignRandomized(&priv.slhdsa, r, slhMsg, nil)
	if err != nil {
		zero(edSig)
		zero(mldsaSig)
		return nil, fmt.Errorf("pqc: sign slh-dsa: %w", err)
	}

	return &Signature{
		Ed25519: edSig,
		MLDSA65: mldsaSig,
		SLHDSA:  slhSig,
	}, nil
}

// Verify verifies a hybrid signature over msg. All three component
// signatures must verify; failure of any component returns ErrVerifyFailed
// identifying the component. No key or signature material is included in
// errors.
func Verify(pub *PublicKey, msg []byte, sig *Signature) error {
	if pub == nil {
		return fmt.Errorf("%w: nil public key", ErrInvalidKey)
	}
	if sig == nil {
		return fmt.Errorf("%w: nil signature", ErrVerifyFailed)
	}
	if err := validatePublicKey(pub); err != nil {
		return err
	}
	if err := validateSignature(sig); err != nil {
		return err
	}

	payload := domainSeparated(msg)

	if !ed25519.Verify(pub.Ed25519, payload, sig.Ed25519) {
		return fmt.Errorf("%w: ed25519", ErrVerifyFailed)
	}

	var mldsaPub mldsa65.PublicKey
	if err := mldsaPub.UnmarshalBinary(pub.MLDSA65); err != nil {
		return fmt.Errorf("%w: ml-dsa-65 public key", ErrInvalidKey)
	}
	if !mldsa65.Verify(&mldsaPub, payload, nil, sig.MLDSA65) {
		return fmt.Errorf("%w: ml-dsa-65", ErrVerifyFailed)
	}

	var slhPub slhdsa.PublicKey
	slhPub.ID = slhdsa.SHA2_128s
	if err := slhPub.UnmarshalBinary(pub.SLHDSA); err != nil {
		return fmt.Errorf("%w: slh-dsa public key", ErrInvalidKey)
	}
	if slhPub.ID != slhdsa.SHA2_128s {
		return fmt.Errorf("%w: slh-dsa public key", ErrInvalidKey)
	}
	slhMsg := slhdsa.NewMessage(payload)
	if !slhdsa.Verify(&slhPub, slhMsg, sig.SLHDSA, nil) {
		return fmt.Errorf("%w: slh-dsa", ErrVerifyFailed)
	}

	return nil
}

// VerifyLegacyV6 verifies a legacy ss-cert/v6 Ed25519-only signature.
// The message is verified as-is (no v7 domain prefix) to preserve
// backward compatibility with v6 artifacts.
func VerifyLegacyV6(edPub ed25519.PublicKey, msg, sig []byte) error {
	if l := len(edPub); l != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key length %d", ErrInvalidKey, l)
	}
	if l := len(sig); l != ed25519.SignatureSize {
		return fmt.Errorf("%w: ed25519 signature length %d", ErrVerifyFailed, l)
	}
	if !ed25519.Verify(edPub, msg, sig) {
		return fmt.Errorf("%w: ed25519", ErrVerifyFailed)
	}
	return nil
}

func domainSeparated(msg []byte) []byte {
	prefix := []byte(DomainPrefix)
	out := make([]byte, 0, len(prefix)+1+len(msg))
	out = append(out, prefix...)
	out = append(out, 0x00)
	out = append(out, msg...)
	return out
}

func validatePrivateKeySet(p *PrivateKeySet) error {
	if len(p.ed25519) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: ed25519 private key", ErrInvalidKey)
	}
	if p.mldsa65 == nil {
		return fmt.Errorf("%w: ml-dsa-65 private key", ErrInvalidKey)
	}
	if !p.slhdsa.IsValid() {
		return fmt.Errorf("%w: slh-dsa private key", ErrInvalidKey)
	}
	if p.slhdsa.ID != slhdsa.SHA2_128s {
		return fmt.Errorf("%w: slh-dsa parameter set", ErrInvalidKey)
	}
	return nil
}

func validatePublicKey(pub *PublicKey) error {
	if len(pub.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key length %d", ErrInvalidKey, len(pub.Ed25519))
	}
	if len(pub.MLDSA65) != mldsa65.PublicKeySize {
		return fmt.Errorf("%w: ml-dsa-65 public key length %d", ErrInvalidKey, len(pub.MLDSA65))
	}
	if len(pub.SLHDSA) == 0 || len(pub.SLHDSA) > maxComponentSize {
		return fmt.Errorf("%w: slh-dsa public key length %d", ErrInvalidKey, len(pub.SLHDSA))
	}
	return nil
}

func validateSignature(sig *Signature) error {
	if len(sig.Ed25519) != ed25519.SignatureSize {
		return fmt.Errorf("%w: ed25519 signature length %d", ErrVerifyFailed, len(sig.Ed25519))
	}
	if len(sig.MLDSA65) != mldsa65.SignatureSize {
		return fmt.Errorf("%w: ml-dsa-65 signature length %d", ErrVerifyFailed, len(sig.MLDSA65))
	}
	if len(sig.SLHDSA) == 0 || len(sig.SLHDSA) > maxComponentSize {
		return fmt.Errorf("%w: slh-dsa signature length %d", ErrVerifyFailed, len(sig.SLHDSA))
	}
	total := len(sig.Ed25519) + len(sig.MLDSA65) + len(sig.SLHDSA)
	if total > maxSignatureTotal {
		return fmt.Errorf("%w: signature too large", ErrVerifyFailed)
	}
	return nil
}
