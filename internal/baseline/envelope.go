package baseline

// envelope.go — signed baseline containers.
//
// The signature covers a canonical encoding that deliberately omits the
// signature field itself. The signer's public key travels inside the envelope,
// which makes standalone verification possible; trusting *who* signed is a
// separate decision (CLI check supports pinning an expected key).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// EnvelopeVersion is the only baseline wire format currently supported.
const EnvelopeVersion = 1

// digestHexLen is the length of a SHA-256 digest in lowercase hex.
const digestHexLen = 2 * sha256Size

const sha256Size = 32

// ErrInvalidSignature classifies an envelope whose Ed25519 signature does not
// match its canonical document.
var ErrInvalidSignature = errors.New("baseline: invalid signature")

// ErrMalformedBaseline classifies an envelope that cannot be verified because
// its wire format is missing or unsupported. Like ErrInvalidSignature it is a
// fail-closed integrity failure, but the signature itself was not evaluated:
// calling a version or digest error "invalid signature" would blame
// cryptography for a format bug.
var ErrMalformedBaseline = errors.New("baseline: malformed baseline")

// Integrity labels are shared by the library verdict and the CLI so one class
// of failure is never described differently at different entry points.
const (
	LabelInvalid    = "INVALID"
	LabelMalformed  = "MALFORMED"
	LabelNotChecked = "NOT CHECKED"
)

// IntegrityLabel classifies a load or verification error for operators. It is
// a label only: every classified error still means the baseline failed.
func IntegrityLabel(err error) string {
	switch {
	case errors.Is(err, ErrMalformedBaseline):
		return LabelMalformed
	case errors.Is(err, ErrInvalidSignature):
		return LabelInvalid
	default:
		return LabelNotChecked
	}
}

// IsIntegrityFailure reports whether err is a fail-closed signature or wire
// format failure. I/O and configuration errors are not integrity failures.
func IsIntegrityFailure(err error) bool {
	return errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrMalformedBaseline)
}

// Envelope is a signed baseline artifact.
type Envelope struct {
	Version      int      `json:"version"`
	Snapshot     Snapshot `json:"snapshot"`
	PublicKeyHex string   `json:"public_key_hex"`
	Signature    []byte   `json:"signature"`
}

// canonicalEnvelope is the exact set of fields covered by the signature.
type canonicalEnvelope struct {
	Version      int      `json:"version"`
	Snapshot     Snapshot `json:"snapshot"`
	PublicKeyHex string   `json:"public_key_hex"`
}

// canonicalDocument reuses one definition for signing and verification so the
// two can never drift apart.
func canonicalDocument(env *Envelope) (canonicalEnvelope, error) {
	if env == nil {
		return canonicalEnvelope{}, errors.New("baseline: nil envelope")
	}
	return canonicalEnvelope{
		Version:      env.Version,
		Snapshot:     env.Snapshot,
		PublicKeyHex: env.PublicKeyHex,
	}, nil
}

// Canonical returns the deterministic JSON bytes covered by the signature.
// The signature field is intentionally absent.
func Canonical(env *Envelope) ([]byte, error) {
	doc, err := canonicalDocument(env)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("baseline: encode canonical envelope: %w", err)
	}
	return data, nil
}

// Sign sets the version and signer key and signs the canonical envelope.
// Only keypairs with a valid Ed25519 public half are accepted.
func Sign(env *Envelope, kp *attest.Keypair) error {
	if env == nil {
		return errors.New("baseline: nil envelope")
	}
	if kp == nil || len(kp.Public) != ed25519.PublicKeySize {
		return errors.New("baseline: signing requires a valid Ed25519 keypair")
	}
	env.Version = EnvelopeVersion
	env.PublicKeyHex = attest.PublicKeyHex(kp.Public)
	msg, err := Canonical(env)
	if err != nil {
		return err
	}
	sig, err := attest.Sign(kp, msg)
	if err != nil {
		return err
	}
	env.Signature = sig
	return nil
}

// Verify checks the envelope structure and its Ed25519 signature.
// Any malformed or altered field is rejected; no key file is needed because
// the public half is carried in the envelope.
func Verify(env *Envelope) error {
	doc, err := canonicalDocument(env)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedBaseline, err)
	}
	if doc.Version != EnvelopeVersion {
		return fmt.Errorf("%w: unsupported version %d (want %d)", ErrMalformedBaseline, doc.Version, EnvelopeVersion)
	}
	if len(doc.Snapshot.ReportDigest) != digestHexLen {
		return fmt.Errorf("%w: report digest is missing or malformed", ErrMalformedBaseline)
	}
	if _, err := hex.DecodeString(doc.Snapshot.ReportDigest); err != nil {
		return fmt.Errorf("%w: report digest is not hex: %v", ErrMalformedBaseline, err)
	}
	pub, err := attest.ParsePublicKeyHex(doc.PublicKeyHex)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedBaseline, err)
	}
	msg, err := Canonical(env)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedBaseline, err)
	}
	if !attest.VerifySig(pub, msg, env.Signature) {
		return fmt.Errorf("%w: Ed25519 signature does not match the snapshot", ErrInvalidSignature)
	}
	return nil
}
