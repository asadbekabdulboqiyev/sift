package attest

// signer_hsm.go — the vendor-neutral half of hardware-HSM support.
//
// The PKCS#11 C library is deployment-specific (module path, token, PIN), so
// Sift defines the small session contract a hardware integration must satisfy
// and keeps the actual binding outside the core build. The `pkcs11` build tag
// compiles in PKCS11HSMSigner, which only ever calls this interface; a
// deployment registers its session factory at startup.

import (
	"context"
	"crypto"
	"errors"
	"sync"
)

// ErrPKCS11NotBuilt is returned whenever a pkcs11:// ref is used by a binary
// that was not built with `-tags pkcs11`.
var ErrPKCS11NotBuilt = errors.New("attest: pkcs11 support is not compiled in (build with -tags pkcs11)")

// HSMSession is a handle to a signing key inside a hardware token. Sign
// receives the SHA-256 digest. Close releases the session and any login.
type HSMSession interface {
	Sign(digest []byte) ([]byte, error)
	PublicKey() crypto.PublicKey
	KeyID() string
	Close() error
}

// HSMSessionFactory opens an HSM session for a pkcs11:// ref.
type HSMSessionFactory func(ctx context.Context, ref string) (HSMSession, error)

var (
	pkcs11FactoryMu sync.RWMutex
	pkcs11Factory   HSMSessionFactory
)

// RegisterPKCS11Factory installs the deployment's session factory. It is the
// only global state PKCS#11 support needs; builds without the pkcs11 tag still
// accept it but refuse to resolve pkcs11:// refs.
func RegisterPKCS11Factory(f HSMSessionFactory) {
	pkcs11FactoryMu.Lock()
	defer pkcs11FactoryMu.Unlock()
	pkcs11Factory = f
}

func currentPKCS11Factory() HSMSessionFactory {
	pkcs11FactoryMu.RLock()
	defer pkcs11FactoryMu.RUnlock()
	return pkcs11Factory
}
