// Package revocation implements signed statements that an artifact (a
// certificate or a sealed audit report) is no longer valid.
//
// A statement is signed by the SAME key that signed the artifact, and binds
// the artifact's id and the SHA-256 of its canonical signed payload. The
// statement can be anchored in the transparency log, so a revocation cannot be
// silently backdated or hidden by the issuer: the log entry is a public,
// append-only commitment, and a portable inclusion proof of it travels with
// the artifact.
//
// The statement alone is already decisive offline (the issuer's signature is
// checked against the artifact's own signer key). The optional bundle proves
// the statement was published, not just minted.
package revocation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// Version identifies the statement format.
const Version = "sift-revocation/v1"

// Statement is a signed revocation record for one artifact.
type Statement struct {
	Version        string `json:"version"`
	ArtifactKind   string `json:"artifact_kind"` // certificate | audit360
	ArtifactID     string `json:"artifact_id"`
	ArtifactSHA256 string `json:"artifact_sha256"` // digest of the canonical signed payload
	Reason         string `json:"reason,omitempty"`
	RevokedAt      string `json:"revoked_at"` // RFC3339Nano (UTC)
	IssuerKey      string `json:"issuer_key"` // hex Ed25519 public key
	Signature      string `json:"signature"`  // hex Ed25519 over signedBytes
}

// Proof is a statement plus an optional inclusion proof that it is logged.
type Proof struct {
	Statement Statement        `json:"statement"`
	Bundle    *translog.Bundle `json:"bundle,omitempty"`
}

// signedBytes is the canonical byte string the issuer signs. Every decision
// field is bound, so none can be swapped after signing.
func (s Statement) signedBytes() []byte {
	return []byte(Version + "\n" +
		s.ArtifactKind + "\n" +
		s.ArtifactID + "\n" +
		s.ArtifactSHA256 + "\n" +
		s.RevokedAt + "\n" +
		s.Reason + "\n" +
		s.IssuerKey)
}

// Digest returns the hex SHA-256 of artifact.
func Digest(artifact []byte) string {
	sum := sha256.Sum256(artifact)
	return hex.EncodeToString(sum[:])
}

// Sign creates a statement for artifact, signed with kp.
func Sign(kp *attest.Keypair, kind, id string, artifact []byte, reason string, now time.Time) (Statement, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return Statement{}, fmt.Errorf("revocation: signing requires a valid Ed25519 private key")
	}
	if kind == "" || id == "" || len(artifact) == 0 {
		return Statement{}, fmt.Errorf("revocation: kind, id and artifact are required")
	}
	s := Statement{
		Version:        Version,
		ArtifactKind:   kind,
		ArtifactID:     id,
		ArtifactSHA256: Digest(artifact),
		Reason:         reason,
		RevokedAt:      now.UTC().Format(time.RFC3339Nano),
		IssuerKey:      hex.EncodeToString(kp.Public),
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(kp.Private, s.signedBytes()))
	return s, nil
}

// Marshal returns the canonical statement bytes that are anchored in the log.
func (s Statement) Marshal() []byte {
	b, _ := json.Marshal(s)
	return b
}

// ParseStatement decodes a statement.
func ParseStatement(data []byte) (Statement, error) {
	var s Statement
	if err := json.Unmarshal(data, &s); err != nil {
		return Statement{}, fmt.Errorf("revocation: parse statement: %w", err)
	}
	if s.Version != Version {
		return Statement{}, fmt.Errorf("revocation: unsupported version %q", s.Version)
	}
	return s, nil
}

// VerifySignature checks the statement's own signature against the key it
// names. It proves the statement is intact, not that the key was authorized.
func (s Statement) VerifySignature() error {
	pub, err := hex.DecodeString(s.IssuerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("revocation: malformed issuer key")
	}
	sig, err := hex.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("revocation: malformed signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), s.signedBytes(), sig) {
		return fmt.Errorf("revocation: statement signature does not verify")
	}
	return nil
}

// Matches checks the statement is about exactly this artifact and version.
func (s Statement) Matches(kind, id string, artifact []byte) error {
	if s.Version != Version {
		return fmt.Errorf("revocation: unsupported version %q", s.Version)
	}
	if s.ArtifactKind != kind {
		return fmt.Errorf("revocation: statement is for %q, not %q", s.ArtifactKind, kind)
	}
	if s.ArtifactID != id {
		return fmt.Errorf("revocation: statement is for %q, not %q", s.ArtifactID, id)
	}
	if s.ArtifactSHA256 != Digest(artifact) {
		return fmt.Errorf("revocation: statement does not bind this artifact's payload")
	}
	return nil
}

// Verify checks the statement matches the artifact, is signed by the artifact's
// issuer key, and (when present) that the bundle proves it is logged.
func (p Proof) Verify(kind, id string, artifact []byte, issuerKey ed25519.PublicKey, logKey, witnessKey ed25519.PublicKey) error {
	s := p.Statement
	if err := s.Matches(kind, id, artifact); err != nil {
		return err
	}
	if err := s.VerifySignature(); err != nil {
		return err
	}
	if issuerKey != nil {
		if hex.EncodeToString(issuerKey) != s.IssuerKey {
			return fmt.Errorf("revocation: statement was not signed by the artifact's issuer key")
		}
	}
	if p.Bundle != nil {
		if err := translog.VerifyBundle(*p.Bundle, s.Marshal(), logKey, witnessKey, false); err != nil {
			return fmt.Errorf("revocation: inclusion proof: %w", err)
		}
		if p.Bundle.Anchor.Kind != "revocation" || p.Bundle.Anchor.ID != id {
			return fmt.Errorf("revocation: inclusion proof is for a different record")
		}
	}
	return nil
}

// Logged reports whether the proof carries an inclusion proof.
func (p Proof) Logged() bool { return p.Bundle != nil }
