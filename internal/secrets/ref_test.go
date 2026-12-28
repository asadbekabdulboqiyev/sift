package secrets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func fakeKV(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("X-Vault-Token") != "kv-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/secret/data/loadtest" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"token":  "s3cret-token",
					"nested": map[string]any{"k": "v"},
				},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestRefResolverVault(t *testing.T) {
	srv, _ := fakeKV(t)
	r := &RefResolver{Vault: &VaultKVClient{cfg: VaultKVConfig{Address: srv.URL, Token: "kv-token"}}}

	b, err := r.ResolveBytes(context.Background(), "vault://secret/loadtest#token")
	if err != nil {
		t.Fatalf("ResolveBytes: %v", err)
	}
	if string(b) != "s3cret-token" {
		t.Fatalf("resolved %q, want s3cret-token", b)
	}
	Zero(b)
	for i, c := range b {
		if c != 0 {
			t.Fatalf("Zero left byte %d = %d", i, c)
		}
	}

	// Non-string fields come back as JSON.
	b2, err := r.ResolveBytes(context.Background(), "vault://secret/loadtest#nested")
	if err != nil {
		t.Fatalf("ResolveBytes nested: %v", err)
	}
	if string(b2) != `{"k":"v"}` {
		t.Fatalf("nested = %s", b2)
	}
}

func TestRefResolverVaultFailsClosed(t *testing.T) {
	srv, _ := fakeKV(t)
	r := &RefResolver{Vault: &VaultKVClient{cfg: VaultKVConfig{Address: srv.URL, Token: "kv-token"}}}
	if _, err := r.ResolveBytes(context.Background(), "vault://secret/loadtest#missing"); err == nil {
		t.Fatal("missing field resolved without error")
	}
	if _, err := r.ResolveBytes(context.Background(), "vault://secret/absent#token"); err == nil {
		t.Fatal("missing path resolved without error")
	}
	if _, err := r.ResolveBytes(context.Background(), "vault://secret/loadtest"); err == nil {
		t.Fatal("ref without a field resolved without error (no default value field present)")
	}
	bad := &RefResolver{Vault: &VaultKVClient{cfg: VaultKVConfig{Address: srv.URL, Token: "wrong"}}}
	if _, err := bad.ResolveBytes(context.Background(), "vault://secret/loadtest#token"); err == nil {
		t.Fatal("HTTP 403 resolved without error")
	}

	// No Vault client configured: vault refs fail closed, env refs still work.
	noVault := &RefResolver{Getenv: func(k string) string { return map[string]string{"K": "v"}[k] }}
	if _, err := noVault.ResolveBytes(context.Background(), "vault://secret/loadtest#token"); err == nil {
		t.Fatal("vault ref resolved without a Vault client")
	}
	if b, err := noVault.ResolveBytes(context.Background(), "env://K"); err != nil || string(b) != "v" {
		t.Fatalf("env ref = %q, %v", b, err)
	}
	if _, err := noVault.ResolveBytes(context.Background(), "env://UNSET"); err == nil {
		t.Fatal("unset env var resolved without error")
	}
	if _, err := noVault.ResolveBytes(context.Background(), "plain"); err == nil {
		t.Fatal("a plain string was treated as a ref")
	}
	if _, err := noVault.ResolveBytes(context.Background(), "file:///x"); err == nil {
		t.Fatal("unknown scheme resolved without error")
	}
}

func TestNewVaultKVClientValidation(t *testing.T) {
	if _, err := NewVaultKVClient(VaultKVConfig{}); err == nil {
		t.Fatal("empty config accepted")
	}
	if _, err := NewVaultKVClient(VaultKVConfig{Address: "::bad::"}); err == nil {
		t.Fatal("invalid address accepted")
	}
	c, err := NewVaultKVClient(VaultKVConfig{Address: "http://127.0.0.1:8200"})
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := c.Read(context.Background(), "secret", "p", "f"); err == nil {
		t.Fatal("Read without a token succeeded")
	}
}

func TestResolveSecretRefs(t *testing.T) {
	r := &RefResolver{Getenv: func(k string) string {
		return map[string]string{"TOKEN": "abc", "USER": "u1"}[k]
	}}
	ctx := context.Background()

	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"env://TOKEN", "abc"},
		{"Bearer ${env://TOKEN}", "Bearer abc"},
		{"${env://USER}:${env://TOKEN}", "u1:abc"},
		{"keep ${not-a-ref} as-is", "keep ${not-a-ref} as-is"},
		{"unterminated ${env://TOKEN", "unterminated ${env://TOKEN"},
	}
	for _, c := range cases {
		got, err := ResolveSecretRefs(ctx, r, c.in)
		if err != nil {
			t.Fatalf("ResolveSecretRefs(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("ResolveSecretRefs(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	if _, err := ResolveSecretRefs(ctx, r, "env://UNSET"); err == nil {
		t.Fatal("unset env var resolved without error")
	}
	// A nil resolver is fine when there is nothing to resolve.
	if got, err := ResolveSecretRefs(ctx, nil, "plain"); err != nil || got != "plain" {
		t.Fatalf("nil resolver on plain text = %q, %v", got, err)
	}
}

func TestIsSecretRef(t *testing.T) {
	for s, want := range map[string]bool{
		"vault://secret/x#y": true,
		"env://HOME":         true,
		"plain":              false,
		"https://example":    false,
	} {
		if got := IsSecretRef(s); got != want {
			t.Errorf("IsSecretRef(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestVaultRefResolverFromEnv(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	r := VaultRefResolverFromEnv()
	if r.Vault != nil {
		t.Fatal("Vault client built without VAULT_ADDR")
	}
	t.Setenv("VAULT_ADDR", "http://127.0.0.1:8200")
	t.Setenv("VAULT_TOKEN", "t")
	r = VaultRefResolverFromEnv()
	if r.Vault == nil {
		t.Fatal("Vault client not built with VAULT_ADDR")
	}
	if r.Vault.cfg.Address != "http://127.0.0.1:8200" || r.Vault.cfg.Token != "t" {
		t.Fatalf("client config = %+v", r.Vault.cfg)
	}
}
