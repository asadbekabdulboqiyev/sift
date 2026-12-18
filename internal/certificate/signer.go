package certificate

// signer.go — ss-cert issuance through the attest.Signer abstraction.
//
// The classic Issue* functions take an in-memory *attest.Keypair. These
// variants take a Signer, so the private key can live in Vault Transit, a
// PKCS#11 token or any other backend. The signed bytes are identical: the
// same canonical payload, the same envelope, the same QR statement. Only the
// signature operation moves out of the process.
//
// The ss-cert format is Ed25519-only (the public key is embedded as 32 raw
// bytes and the verifier parses it as Ed25519), so a signer that cannot sign a
// raw message or does not expose an Ed25519 key is refused up front.

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// SignV5WithSigner is SignV5 with a remote or hardware Ed25519 signer.
func SignV5WithSigner(ctx context.Context, s attest.Signer, a Assessment, boundHTML string, env Envelope) (*Certificate, error) {
	signMsg, pub, err := signerForCertificate(s)
	if err != nil {
		return nil, err
	}
	return signEnvelopeWith(func(msg []byte) ([]byte, error) { return signMsg(ctx, msg) }, pub, a, boundHTML, env, VersionV5, canonicalV5)
}

// IssueV5WithSigner is IssueV5Display with a remote or hardware Ed25519
// signer: the same two-pass issuance, the display fields signed.
func IssueV5WithSigner(ctx context.Context, s attest.Signer, a Assessment, prevHash, experimentReference, verifyURL, organization string) (*Certificate, error) {
	signMsg, pub, err := signerForCertificate(s)
	if err != nil {
		return nil, err
	}
	env := Envelope{
		VerifyURL:    strings.TrimSpace(verifyURL),
		Organization: strings.TrimSpace(organization),
	}
	return issueV5With(func(a Assessment, bound string, env Envelope) (*Certificate, error) {
		return signEnvelopeWith(func(msg []byte) ([]byte, error) { return signMsg(ctx, msg) }, pub, a, bound, env, VersionV5, canonicalV5)
	}, a, prevHash, experimentReference, env)
}

func signerForCertificate(s attest.Signer) (func(context.Context, []byte) ([]byte, error), ed25519.PublicKey, error) {
	if s == nil {
		return nil, nil, fmt.Errorf("certificate: signing requires a signer")
	}
	ms, ok := s.(attest.MessageSigner)
	if !ok {
		return nil, nil, fmt.Errorf("certificate: signer %s can only sign digests; ss-cert signs canonical JSON directly", s.KeyID())
	}
	pub, ok := s.PublicKey().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("certificate: ss-cert requires an Ed25519 signer (got %s)", s.KeyID())
	}
	return ms.SignMessage, pub, nil
}
