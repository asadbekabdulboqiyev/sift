//go:build pkcs11

package attest

// signer_pkcs11.go — hardware-HSM Signer, compiled only with `-tags pkcs11`.
//
// The C PKCS#11 binding is provided by the deployment through HSMSession
// (see signer_hsm.go); this file owns the signer lifecycle and the resolver
// wiring. The private key never leaves the token.

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"sync"
)

// PKCS11HSMSigner signs through a hardware session.
type PKCS11HSMSigner struct {
	sess HSMSession

	mu     sync.Mutex
	closed bool
}

// NewPKCS11HSMSigner wraps sess. It fails closed when the session is nil or
// exposes no public key.
func NewPKCS11HSMSigner(sess HSMSession) (*PKCS11HSMSigner, error) {
	if sess == nil {
		return nil, errors.New("attest: pkcs11 signer: nil session")
	}
	if sess.PublicKey() == nil {
		return nil, errors.New("attest: pkcs11 signer: session exposes no public key")
	}
	return &PKCS11HSMSigner{sess: sess}, nil
}

// Sign signs digest on the token.
func (s *PKCS11HSMSigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("attest: pkcs11 signer: session is closed")
	}
	if len(digest) == 0 {
		return nil, errors.New("attest: pkcs11 signer: empty digest")
	}
	sig, err := s.sess.Sign(digest)
	if err != nil {
		return nil, fmt.Errorf("attest: pkcs11 signer: %w", err)
	}
	if len(sig) == 0 {
		return nil, errors.New("attest: pkcs11 signer: token returned an empty signature")
	}
	return sig, nil
}

// PublicKey returns the token's public key.
func (s *PKCS11HSMSigner) PublicKey() crypto.PublicKey { return s.sess.PublicKey() }

// KeyID returns the token key's stable identifier.
func (s *PKCS11HSMSigner) KeyID() string { return s.sess.KeyID() }

// Close releases the session exactly once.
func (s *PKCS11HSMSigner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.sess.Close()
}

// PKCS11Resolver opens sessions through the registered factory.
type PKCS11Resolver struct{}

// Resolve opens and wraps a session for ref.
func (PKCS11Resolver) Resolve(ctx context.Context, ref string) (Signer, error) {
	f := currentPKCS11Factory()
	if f == nil {
		return nil, errors.New("attest: pkcs11: no session factory registered (call attest.RegisterPKCS11Factory)")
	}
	sess, err := f(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("attest: pkcs11: open session: %w", err)
	}
	s, err := NewPKCS11HSMSigner(sess)
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	return s, nil
}

func pkcs11Resolver() KeyResolver { return PKCS11Resolver{} }
