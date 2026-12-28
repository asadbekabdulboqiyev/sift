//go:build !pkcs11

package attest

// signer_pkcs11_stub.go — the non-HSM build.
//
// It keeps the exported names available so configuration mentioning pkcs11
// compiles everywhere, and fails closed with ErrPKCS11NotBuilt instead of
// pretending a software key is hardware.

import (
	"context"
	"crypto"
	"fmt"
)

// PKCS11HSMSigner is a placeholder in builds without the pkcs11 tag.
type PKCS11HSMSigner struct{}

// NewPKCS11HSMSigner always fails in a non-pkcs11 build.
func NewPKCS11HSMSigner(_ HSMSession) (*PKCS11HSMSigner, error) {
	return nil, ErrPKCS11NotBuilt
}

// Sign always fails in a non-pkcs11 build.
func (*PKCS11HSMSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, ErrPKCS11NotBuilt
}

// PublicKey returns nil in a non-pkcs11 build.
func (*PKCS11HSMSigner) PublicKey() crypto.PublicKey { return nil }

// KeyID returns "" in a non-pkcs11 build.
func (*PKCS11HSMSigner) KeyID() string { return "" }

// pkcs11UnavailableResolver explains why a pkcs11:// ref cannot be used in
// this build instead of resolving it to something weaker.
type pkcs11UnavailableResolver struct{}

// Resolve always fails with ErrPKCS11NotBuilt.
func (pkcs11UnavailableResolver) Resolve(context.Context, string) (Signer, error) {
	if currentPKCS11Factory() != nil {
		return nil, fmt.Errorf("%w (a session factory was registered, but this binary was built without the tag)", ErrPKCS11NotBuilt)
	}
	return nil, ErrPKCS11NotBuilt
}

func pkcs11Resolver() KeyResolver { return pkcs11UnavailableResolver{} }
