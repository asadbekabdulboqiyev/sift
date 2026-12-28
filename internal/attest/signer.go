package attest

// signer.go — a signing abstraction for enterprise key management.
//
// The protocol has always signed with an in-process Ed25519 private key. Banks
// rarely allow raw private keys on disk, so the same signing surface is
// expressed as an interface: a Signer owns a key it never has to export, and a
// KeyResolver turns a reference (a file path, vault://, awskms://, pkcs11://)
// into such a Signer. The local PEM implementation preserves the original
// behaviour exactly; remote backends live in signer_vault.go,
// signer_awskms.go and the build-tagged signer_pkcs11.go.
//
// Sign receives the SHA-256 digest of the payload, not the payload itself:
// every backend in this repository signs digests, and a KMS/HSM that only
// exposes "sign this digest" APIs fits the same contract.
//
// Fail-closed rules:
//   - a resolver refuses an unknown scheme instead of silently falling back
//     to a local file;
//   - a remote backend returns an error on any non-2xx response, malformed
//     body or missing signature field;
//   - tokens and private key material are never part of an error message.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Signer signs a pre-hashed digest with a key it manages.
type Signer interface {
	// Sign returns the signature over digest (the SHA-256 of the payload).
	// It must fail closed: no partial or zero signature on error.
	Sign(ctx context.Context, digest []byte) ([]byte, error)
	// PublicKey returns the public half of the signing key.
	PublicKey() crypto.PublicKey
	// KeyID is a stable identifier for the key: lowercase Ed25519 public key
	// hex when the key is Ed25519 (the convention of this protocol), or
	// "sha256:<hex>" of the PKIX encoding otherwise.
	KeyID() string
}

// KeyResolver resolves a key reference into a Signer.
type KeyResolver interface {
	Resolve(ctx context.Context, ref string) (Signer, error)
}

// Primer is implemented by signers that must talk to a remote service before
// PublicKey is meaningful. Resolvers call Prime once during Resolve so a
// resolved Signer is always ready to answer PublicKey without an error path.
type Primer interface {
	Prime(ctx context.Context) error
}

// MessageSigner is implemented by signers that can sign an arbitrary message,
// not only a digest. The ss-cert format signs canonical JSON directly with
// Ed25519, so certificate sealing needs this interface; KMS backends that only
// accept digests deliberately do not implement it.
type MessageSigner interface {
	SignMessage(ctx context.Context, msg []byte) ([]byte, error)
}

// Signer refs understood by DefaultKeyResolver.
const (
	SchemeFile   = "file"
	SchemeVault  = "vault"
	SchemeAWSKMS = "awskms"
	SchemePKCS11 = "pkcs11"
)

// ErrUnknownSignerScheme is returned for a ref whose scheme has no backend.
var ErrUnknownSignerScheme = errors.New("attest: unknown signer scheme")

// KeyIDFor derives the protocol key id for pub.
func KeyIDFor(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return hex.EncodeToString(k)
	case *ed25519.PublicKey:
		if k != nil {
			return hex.EncodeToString(*k)
		}
		return ""
	}
	if pub == nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// PublicKeyHexAny renders pub as the hex form the certificates use when it is
// Ed25519, and as the KeyIDFor form otherwise.
func PublicKeyHexAny(pub crypto.PublicKey) string {
	if k, ok := pub.(ed25519.PublicKey); ok {
		return hex.EncodeToString(k)
	}
	return KeyIDFor(pub)
}

// Digest is the SHA-256 of payload: the message every Signer signs.
func Digest(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return sum[:]
}

// --- local PEM signer (default, backward compatible) ---

// LocalPEMSigner signs with an Ed25519 keypair stored as a PEM file, the
// historical Sift behaviour. The key is loaded once, on first use.
type LocalPEMSigner struct {
	path string

	mu     sync.Mutex
	kp     *Keypair
	loadEr error
}

// NewLocalPEMSigner returns a signer backed by the keypair at path. The file
// is read lazily so constructing the signer cannot fail or touch disk.
func NewLocalPEMSigner(path string) *LocalPEMSigner {
	return &LocalPEMSigner{path: path}
}

// Path returns the PEM file the signer reads.
func (s *LocalPEMSigner) Path() string { return s.path }

func (s *LocalPEMSigner) keypair() (*Keypair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kp != nil {
		return s.kp, nil
	}
	if s.loadEr != nil {
		return nil, s.loadEr
	}
	kp, err := LoadKeypairPEM(s.path)
	if err != nil {
		// Do not cache a transient read error forever; cache only success.
		return nil, err
	}
	s.kp = kp
	return kp, nil
}

// Sign signs digest with the local Ed25519 key.
func (s *LocalPEMSigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	kp, err := s.keypair()
	if err != nil {
		return nil, fmt.Errorf("attest: local signer: %w", err)
	}
	return Sign(kp, digest)
}

// SignMessage signs an arbitrary message (Ed25519 has no separate pre-hash).
func (s *LocalPEMSigner) SignMessage(_ context.Context, msg []byte) ([]byte, error) {
	return s.Sign(context.Background(), msg)
}

// PublicKey returns the Ed25519 public key, or nil when it cannot be loaded.
func (s *LocalPEMSigner) PublicKey() crypto.PublicKey {
	kp, err := s.keypair()
	if err != nil {
		return nil
	}
	return kp.Public
}

// KeyID returns the lowercase Ed25519 public key hex.
func (s *LocalPEMSigner) KeyID() string { return KeyIDFor(s.PublicKey()) }

// Keypair returns the loaded keypair for callers that still need the raw key
// (for example the certificate issuer, whose format embeds the public key).
func (s *LocalPEMSigner) Keypair() (*Keypair, error) { return s.keypair() }

// KeypairSigner adapts an in-memory Keypair to Signer.
type KeypairSigner struct{ KP *Keypair }

// Sign signs digest with the wrapped keypair.
func (s KeypairSigner) Sign(_ context.Context, digest []byte) ([]byte, error) {
	if s.KP == nil {
		return nil, errors.New("attest: keypair signer has no key")
	}
	return Sign(s.KP, digest)
}

// SignMessage signs an arbitrary message with the wrapped keypair.
func (s KeypairSigner) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	return s.Sign(ctx, msg)
}

// PublicKey returns the Ed25519 public key.
func (s KeypairSigner) PublicKey() crypto.PublicKey {
	if s.KP == nil {
		return nil
	}
	return s.KP.Public
}

// KeyID returns the lowercase Ed25519 public key hex.
func (s KeypairSigner) KeyID() string { return KeyIDFor(s.PublicKey()) }

// ErrorSigner is a Signer that always fails. Callers use it to surface a
// configuration error through the normal fail-closed path instead of silently
// falling back to a weaker key.
type ErrorSigner struct{ Err error }

// Sign always returns the configured error.
func (e ErrorSigner) Sign(context.Context, []byte) ([]byte, error) {
	if e.Err == nil {
		return nil, errors.New("attest: signer is unavailable")
	}
	return nil, e.Err
}

// PublicKey returns nil: an error signer has no usable key.
func (ErrorSigner) PublicKey() crypto.PublicKey { return nil }

// KeyID returns "".
func (ErrorSigner) KeyID() string { return "" }

// --- resolver registry ---

// MultiResolver dispatches on the ref scheme. A ref without "://" is a file
// path, so existing flags keep working unchanged.
type MultiResolver struct {
	// Backends maps a scheme to its resolver. A nil entry is a scheme that
	// exists in the configuration surface but was not registered.
	Backends map[string]KeyResolver
}

// Resolve resolves ref using the registered backend for its scheme.
func (m *MultiResolver) Resolve(ctx context.Context, ref string) (Signer, error) {
	scheme, rest := SplitSignerRef(ref)
	backend, ok := m.Backends[scheme]
	if !ok || backend == nil {
		if scheme == SchemePKCS11 {
			return nil, ErrPKCS11NotBuilt
		}
		return nil, fmt.Errorf("%w %q (supported: file, vault, awskms, pkcs11)", ErrUnknownSignerScheme, scheme)
	}
	s, err := backend.Resolve(ctx, rest)
	if err != nil {
		return nil, err
	}
	if p, ok := s.(Primer); ok {
		if err := p.Prime(ctx); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// SplitSignerRef returns the scheme and the scheme-specific remainder. A ref
// with no "://" is a plain file path.
func SplitSignerRef(ref string) (string, string) {
	i := strings.Index(ref, "://")
	if i < 0 {
		return SchemeFile, ref
	}
	return strings.ToLower(ref[:i]), ref[i+3:]
}

// FileResolver resolves file paths to LocalPEMSigners.
type FileResolver struct{}

// Resolve returns a LocalPEMSigner for path.
func (FileResolver) Resolve(_ context.Context, path string) (Signer, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("attest: empty key path")
	}
	return NewLocalPEMSigner(path), nil
}

// DefaultKeyResolver returns the resolver used by the CLI: file://, vault://,
// awskms:// and (when compiled with -tags pkcs11) pkcs11://.
func DefaultKeyResolver() KeyResolver {
	return &MultiResolver{Backends: map[string]KeyResolver{
		SchemeFile:   FileResolver{},
		SchemeVault:  &VaultResolver{},
		SchemeAWSKMS: &AWSKMSResolver{},
		SchemePKCS11: pkcs11Resolver(),
	}}
}

// ResolveSigner resolves ref with DefaultKeyResolver.
func ResolveSigner(ctx context.Context, ref string) (Signer, error) {
	return DefaultKeyResolver().Resolve(ctx, ref)
}

// SignerFromEnv returns the signer configured through SIFT_SIGNER, or nil
// when the variable is unset.
func SignerFromEnv(ctx context.Context) (Signer, error) {
	ref := strings.TrimSpace(os.Getenv("SIFT_SIGNER"))
	if ref == "" {
		return nil, nil
	}
	return ResolveSigner(ctx, ref)
}

// --- shared HTTP plumbing for remote backends ---

// newBackendHTTPClient returns a client with strict timeouts and a TLS floor
// of 1.2 for every remote signer.
func newBackendHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		},
	}
}

// readBoundedBody reads at most limit bytes of a response body.
func readBoundedBody(resp *http.Response, limit int64) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		return nil, fmt.Errorf("attest: response body exceeds %d bytes", limit)
	}
	return buf, nil
}
