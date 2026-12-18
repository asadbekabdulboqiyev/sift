package attest

// signer_vault.go — HashiCorp Vault Transit backend for Signer.
//
// Vault Transit keeps the private key inside Vault and exposes only
// "sign this digest" and "read the public key" endpoints, which is exactly the
// bank requirement: no raw private key on the Sift host. The client is plain
// net/http + encoding/json, no Vault SDK.
//
// Configuration comes from the ref and the environment:
//
//	vault://<mount>/<key-name>      e.g. vault://transit/sift-signing
//	vault://<key-name>             mount defaults to "transit"
//
//	VAULT_ADDR        server address (required)
//	VAULT_TOKEN       token (or VAULT_TOKEN_FILE with a file holding it)
//	VAULT_NAMESPACE   enterprise namespace (optional)
//
// The token is read once and never included in an error or log line.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
)

// VaultConfig configures the Transit backend.
type VaultConfig struct {
	Address string
	Token   string
	// TokenFile is read only when Token is empty.
	TokenFile string
	Namespace string
	Mount     string
	Key       string
	// SignatureAlgorithm is forwarded when set (for example "ed25519" or
	// "pkcs1v15"). Empty lets Vault use the key's default.
	SignatureAlgorithm string
	HTTPClient         *http.Client
}

// VaultSigner signs through Vault Transit.
type VaultSigner struct {
	cfg VaultConfig

	mu    sync.Mutex
	pub   crypto.PublicKey
	keyID string
}

// NewVaultSigner validates cfg and returns the signer.
func NewVaultSigner(cfg VaultConfig) (*VaultSigner, error) {
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("attest: vault signer: VAULT_ADDR (or address) is required")
	}
	u, err := url.Parse(cfg.Address)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("attest: vault signer: invalid address %q", cfg.Address)
	}
	if cfg.Mount == "" {
		cfg.Mount = "transit"
	}
	if cfg.Key == "" {
		return nil, errors.New("attest: vault signer: key name is required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newBackendHTTPClient()
	}
	return &VaultSigner{cfg: cfg}, nil
}

func (s *VaultSigner) token() (string, error) {
	if s.cfg.Token != "" {
		return s.cfg.Token, nil
	}
	if s.cfg.TokenFile != "" {
		// #nosec G304 G703 -- the token file path is operator configuration.
		raw, err := os.ReadFile(s.cfg.TokenFile)
		if err != nil {
			return "", fmt.Errorf("attest: vault signer: read token file: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", errors.New("attest: vault signer: VAULT_TOKEN or VAULT_TOKEN_FILE is required")
}

func (s *VaultSigner) endpoint(path string) string {
	return strings.TrimRight(s.cfg.Address, "/") + "/v1/" + url.PathEscape(s.cfg.Mount) + path
}

func (s *VaultSigner) do(ctx context.Context, method, u string, body []byte) ([]byte, int, error) {
	tok, err := s.token()
	if err != nil {
		return nil, 0, err
	}
	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	} else {
		rdr = bytes.NewReader(nil)
	}
	// #nosec G704 -- the address is operator configuration (VAULT_ADDR), not user input.
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, 0, fmt.Errorf("attest: vault signer: build request: %w", err)
	}
	req.Header.Set("X-Vault-Token", tok)
	if s.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.cfg.Namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// #nosec G704 -- the address is operator configuration (VAULT_ADDR), not user input.
	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		// url.Error includes the URL but never the headers (token).
		return nil, 0, fmt.Errorf("attest: vault signer: request failed: %w", err)
	}
	raw, rerr := readBoundedBody(resp, 1<<20)
	if rerr != nil {
		return nil, resp.StatusCode, fmt.Errorf("attest: vault signer: read response: %w", rerr)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Vault error bodies carry no token; still keep the message short.
		return nil, resp.StatusCode, fmt.Errorf("attest: vault signer: %s %s returned HTTP %d", method, u, resp.StatusCode)
	}
	return raw, resp.StatusCode, nil
}

type vaultSignResponse struct {
	Data struct {
		Signature string `json:"signature"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

type vaultKeyResponse struct {
	Data struct {
		LatestVersion int `json:"latest_version"`
		Keys          map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

// Sign asks Vault Transit to sign digest.
func (s *VaultSigner) Sign(ctx context.Context, digest []byte) ([]byte, error) {
	if len(digest) == 0 {
		return nil, errors.New("attest: vault signer: empty digest")
	}
	payload := map[string]any{
		"input":          base64.StdEncoding.EncodeToString(digest),
		"hash_algorithm": "none",
	}
	if s.cfg.SignatureAlgorithm != "" {
		payload["signature_algorithm"] = s.cfg.SignatureAlgorithm
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("attest: vault signer: encode request: %w", err)
	}
	raw, _, err := s.do(ctx, http.MethodPost, s.endpoint("/sign/"+url.PathEscape(s.cfg.Key)), body)
	if err != nil {
		return nil, err
	}
	var out vaultSignResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("attest: vault signer: decode response: %w", err)
	}
	sig := out.Data.Signature
	if sig == "" {
		return nil, errors.New("attest: vault signer: response carries no signature")
	}
	// Format: "vault:v1:<base64>".
	i := strings.LastIndex(sig, ":")
	if i < 0 || i == len(sig)-1 {
		return nil, errors.New("attest: vault signer: malformed signature")
	}
	decoded, err := base64.StdEncoding.DecodeString(sig[i+1:])
	if err != nil {
		return nil, fmt.Errorf("attest: vault signer: decode signature: %w", err)
	}
	if len(decoded) == 0 {
		return nil, errors.New("attest: vault signer: empty signature")
	}
	return decoded, nil
}

// Prime fetches and caches the public key.
func (s *VaultSigner) Prime(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pub != nil {
		return nil
	}
	raw, _, err := s.do(ctx, http.MethodGet, s.endpoint("/keys/"+url.PathEscape(s.cfg.Key)), nil)
	if err != nil {
		return err
	}
	var out vaultKeyResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("attest: vault signer: decode key response: %w", err)
	}
	pub, err := parseVaultPublicKey(out)
	if err != nil {
		return err
	}
	s.pub = pub
	s.keyID = KeyIDFor(pub)
	return nil
}

func parseVaultPublicKey(out vaultKeyResponse) (crypto.PublicKey, error) {
	if len(out.Data.Keys) == 0 {
		return nil, errors.New("attest: vault signer: key response carries no keys")
	}
	version := out.Data.LatestVersion
	if version == 0 {
		for v := range out.Data.Keys {
			var n int
			if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > version {
				version = n
			}
		}
	}
	entry, ok := out.Data.Keys[fmt.Sprintf("%d", version)]
	if !ok || entry.PublicKey == "" {
		return nil, errors.New("attest: vault signer: latest key version has no public key")
	}
	pk := entry.PublicKey
	if strings.Contains(pk, "BEGIN") {
		block, _ := pem.Decode([]byte(pk))
		if block == nil {
			return nil, errors.New("attest: vault signer: public key is not valid PEM")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("attest: vault signer: parse public key: %w", err)
		}
		return parsed, nil
	}
	// Ed25519 keys come back as base64 of the 32 raw bytes.
	rawKey, err := base64.StdEncoding.DecodeString(pk)
	if err != nil || len(rawKey) != ed25519.PublicKeySize {
		return nil, errors.New("attest: vault signer: unsupported public key encoding")
	}
	return ed25519.PublicKey(rawKey), nil
}

// PublicKey returns the cached public key (nil until Prime succeeds).
func (s *VaultSigner) PublicKey() crypto.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pub
}

// SignMessage signs a raw message. Vault Transit with hash_algorithm "none"
// signs the input as-is, which is Ed25519's behaviour; for other key types the
// caller must send a digest through Sign instead.
func (s *VaultSigner) SignMessage(ctx context.Context, msg []byte) ([]byte, error) {
	s.mu.Lock()
	_, isEd := s.pub.(ed25519.PublicKey)
	s.mu.Unlock()
	if !isEd {
		return nil, errors.New("attest: vault signer: raw-message signing requires an Ed25519 key")
	}
	return s.Sign(ctx, msg)
}

// KeyID returns the cached key id ("" until Prime succeeds).
func (s *VaultSigner) KeyID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyID
}

// VaultResolver resolves vault:// refs using the environment.
type VaultResolver struct {
	// Getenv overrides os.Getenv in tests.
	Getenv func(string) string
	// HTTPClient overrides the default client in tests.
	HTTPClient *http.Client
}

func (r *VaultResolver) getenv(k string) string {
	if r.Getenv != nil {
		return r.Getenv(k)
	}
	return os.Getenv(k)
}

// Resolve parses <mount>/<key> (or just <key>), builds the signer and primes
// its public key so a resolved Signer is immediately usable.
func (r *VaultResolver) Resolve(ctx context.Context, ref string) (Signer, error) {
	ref = strings.Trim(ref, "/")
	if ref == "" {
		return nil, errors.New("attest: vault ref is empty (want vault://<mount>/<key>)")
	}
	mount, key := "transit", ref
	if m, k, found := strings.Cut(ref, "/"); found {
		mount, key = m, k
	}
	if key == "" {
		return nil, errors.New("attest: vault ref names no key")
	}
	s, err := NewVaultSigner(VaultConfig{
		Address:    r.getenv("VAULT_ADDR"),
		Token:      r.getenv("VAULT_TOKEN"),
		TokenFile:  r.getenv("VAULT_TOKEN_FILE"),
		Namespace:  r.getenv("VAULT_NAMESPACE"),
		Mount:      mount,
		Key:        key,
		HTTPClient: r.HTTPClient,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Prime(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
