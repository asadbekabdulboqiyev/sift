package attest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeVault serves Transit sign/keys endpoints backed by a real Ed25519 key,
// so the test signature is genuine and can be verified.
type fakeVault struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	// requests counts every call, for cache assertions.
	requests atomic.Int64
	// failStatus, when non-zero, is returned for every request.
	failStatus int
	// badSignature makes the sign endpoint return a malformed signature.
	badSignature bool
}

func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	f := &fakeVault{pub: pub, priv: priv}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if f.failStatus != 0 {
			w.WriteHeader(f.failStatus)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/transit/keys/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"latest_version": 2,
					"keys": map[string]any{
						"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(f.pub)},
						"2": map[string]any{"public_key": base64.StdEncoding.EncodeToString(f.pub)},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/v1/transit/sign/"):
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Input         string `json:"input"`
				HashAlgorithm string `json:"hash_algorithm"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.HashAlgorithm != "none" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["hash_algorithm must be none for pre-hashed input"]}`))
				return
			}
			digest, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if f.badSignature {
				_, _ = w.Write([]byte(`{"data":{"signature":"garbage"}}`))
				return
			}
			sig := ed25519.Sign(f.priv, digest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func vaultEnv(addr string) func(string) string {
	vals := map[string]string{"VAULT_ADDR": addr, "VAULT_TOKEN": "test-token"}
	return func(k string) string { return vals[k] }
}

func TestVaultSignerSignAndPrime(t *testing.T) {
	f, srv := newFakeVault(t)
	r := &VaultResolver{Getenv: vaultEnv(srv.URL)}
	s, err := r.Resolve(context.Background(), "transit/sift-signing")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	vs := s.(*VaultSigner)
	// Resolve primes: the public key is already cached.
	if got := vs.KeyID(); got != KeyIDFor(f.pub) {
		t.Fatalf("KeyID = %q, want %q", got, KeyIDFor(f.pub))
	}
	before := f.requests.Load()
	if err := vs.Prime(context.Background()); err != nil {
		t.Fatalf("Prime (cached): %v", err)
	}
	if f.requests.Load() != before {
		t.Fatal("Prime hit the server although the key was cached")
	}

	digest := Digest([]byte("audit payload"))
	sig, err := vs.Sign(context.Background(), digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ed25519.Verify(f.pub, digest, sig) {
		t.Fatal("Vault signature does not verify against the fetched public key")
	}
}

func TestVaultSignerFailsClosed(t *testing.T) {
	_, srv := newFakeVault(t)

	// No token: Resolve itself fails closed because priming needs auth.
	r := &VaultResolver{Getenv: func(k string) string {
		if k == "VAULT_ADDR" {
			return srv.URL
		}
		return ""
	}}
	if _, err := r.Resolve(context.Background(), "transit/k"); err == nil {
		t.Fatal("Resolve without a token succeeded")
	}

	// HTTP failure: Resolve fails, and the error never leaks the token.
	f, srv2 := newFakeVault(t)
	f.failStatus = http.StatusInternalServerError
	r2 := &VaultResolver{Getenv: vaultEnv(srv2.URL)}
	_, rerr := r2.Resolve(context.Background(), "transit/k")
	if rerr == nil {
		t.Fatal("Resolve on HTTP 500 succeeded")
	}
	if strings.Contains(rerr.Error(), "test-token") {
		t.Fatal("error message leaks the Vault token")
	}
	vs, verr := NewVaultSigner(VaultConfig{Address: srv2.URL, Token: "test-token", Key: "k"})
	if verr != nil {
		t.Fatalf("NewVaultSigner: %v", verr)
	}
	if _, err := vs.Sign(context.Background(), Digest([]byte("x"))); err == nil {
		t.Fatal("Sign on HTTP 500 succeeded")
	}

	// Malformed signature.
	f2, srv3 := newFakeVault(t)
	f2.badSignature = true
	r3 := &VaultResolver{Getenv: vaultEnv(srv3.URL)}
	s3, err := r3.Resolve(context.Background(), "transit/k")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if _, err := s3.Sign(context.Background(), Digest([]byte("x"))); err == nil {
		t.Fatal("Sign accepted a malformed signature")
	}

	// Empty digest.
	if _, err := s3.Sign(context.Background(), nil); err == nil {
		t.Fatal("Sign accepted an empty digest")
	}
}

func TestVaultResolverEmptyRef(t *testing.T) {
	r := &VaultResolver{Getenv: func(string) string { return "" }}
	if _, err := r.Resolve(context.Background(), ""); err == nil {
		t.Fatal("empty vault ref resolved without error")
	}
	if _, err := r.Resolve(context.Background(), "transit/"); err == nil {
		t.Fatal("vault ref without a key name resolved without error")
	}
}

func TestNewVaultSignerValidation(t *testing.T) {
	if _, err := NewVaultSigner(VaultConfig{}); err == nil {
		t.Fatal("NewVaultSigner accepted an empty config")
	}
	if _, err := NewVaultSigner(VaultConfig{Address: "::bad::", Key: "k"}); err == nil {
		t.Fatal("NewVaultSigner accepted an invalid address")
	}
	if _, err := NewVaultSigner(VaultConfig{Address: "http://127.0.0.1:8200"}); err == nil {
		t.Fatal("NewVaultSigner accepted a config without a key")
	}
}
