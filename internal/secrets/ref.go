package secrets

// ref.go — in-memory resolution of secret references.
//
// A scenario can name a credential instead of embedding it:
//
//	headers:
//	  Authorization: "Bearer ${vault://secret/data/loadtest#token}"
//
// The reference is resolved right before the run, held in memory, and every
// intermediate buffer the resolver allocates is overwritten with zeroes as
// soon as it has been handed over. Two schemes are supported:
//
//	vault://<mount>/<path>#<field>   Vault KV v2 (default field: value)
//	env://<NAME>                    process environment
//
// Honest limit: Go strings are immutable, so a value that ends up in a
// string (a header, a URL) cannot be wiped on demand; only []byte buffers
// can. The resolver therefore returns []byte, zeroes what it owns, and the
// caller decides how long the value must live.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// SchemeVault and SchemeEnv are the recognized secret-reference schemes.
const (
	SchemeVault = "vault"
	SchemeEnv   = "env"
)

// maxSecretBody bounds a KV response so a hostile server cannot exhaust memory.
const maxSecretBody = 1 << 20

// Zero overwrites b with zeroes.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// IsSecretRef reports whether s contains a vault:// or env:// reference.
func IsSecretRef(s string) bool {
	return strings.Contains(s, SchemeVault+"://") || strings.Contains(s, SchemeEnv+"://")
}

// BytesResolver resolves a secret reference into bytes held in memory.
type BytesResolver interface {
	ResolveBytes(ctx context.Context, ref string) ([]byte, error)
}

// VaultKVConfig configures the KV v2 client.
type VaultKVConfig struct {
	Address    string
	Token      string
	TokenFile  string
	Namespace  string
	HTTPClient *http.Client
}

// VaultKVClient reads KV v2 secrets over the Vault HTTP API.
type VaultKVClient struct {
	cfg VaultKVConfig
}

// NewVaultKVClient validates cfg.
func NewVaultKVClient(cfg VaultKVConfig) (*VaultKVClient, error) {
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, errors.New("secrets: vault address is required (VAULT_ADDR)")
	}
	u, err := url.Parse(cfg.Address)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("secrets: invalid vault address %q", cfg.Address)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = defaultKVHTTPClient()
	}
	return &VaultKVClient{cfg: cfg}, nil
}

// defaultKVHTTPClient is used by NewVaultKVClient and by zero-value clients,
// so a VaultKVClient built as a struct literal still has strict timeouts.
func defaultKVHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

func (c *VaultKVClient) client() *http.Client {
	if c.cfg.HTTPClient != nil {
		return c.cfg.HTTPClient
	}
	return defaultKVHTTPClient()
}

func (c *VaultKVClient) token() (string, error) {
	if c.cfg.Token != "" {
		return c.cfg.Token, nil
	}
	if c.cfg.TokenFile != "" {
		raw, err := os.ReadFile(c.cfg.TokenFile)
		if err != nil {
			return "", fmt.Errorf("secrets: read vault token file: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", errors.New("secrets: vault token is required (VAULT_TOKEN or VAULT_TOKEN_FILE)")
}

// Read returns the field of the KV v2 secret at mount/path. A non-string
// value is returned as its JSON encoding.
func (c *VaultKVClient) Read(ctx context.Context, mount, path, field string) ([]byte, error) {
	if mount == "" || path == "" {
		return nil, errors.New("secrets: vault ref needs a mount and a path")
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	u := strings.TrimRight(c.cfg.Address, "/") + "/v1/" + url.PathEscape(mount) + "/data/" + escapePath(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("secrets: build vault request: %w", err)
	}
	req.Header.Set("X-Vault-Token", tok)
	if c.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.cfg.Namespace)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("secrets: vault request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSecretBody+1))
	if err != nil {
		return nil, fmt.Errorf("secrets: read vault response: %w", err)
	}
	defer Zero(raw)
	if len(raw) > maxSecretBody {
		return nil, errors.New("secrets: vault response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("secrets: vault returned HTTP %d for %s", resp.StatusCode, mount+"/"+path)
	}
	var out struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("secrets: decode vault response: %w", err)
	}
	if field == "" {
		field = "value"
	}
	val, ok := out.Data.Data[field]
	if !ok {
		return nil, fmt.Errorf("secrets: vault secret %s/%s has no field %q", mount, path, field)
	}
	var s string
	if err := json.Unmarshal(val, &s); err == nil {
		return []byte(s), nil
	}
	// Non-string value: return its JSON form.
	buf := make([]byte, len(val))
	copy(buf, val)
	return buf, nil
}

func escapePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// RefResolver resolves vault:// and env:// references.
type RefResolver struct {
	// Getenv overrides os.Getenv in tests.
	Getenv func(string) string
	// Vault is used for vault:// refs; nil makes them fail closed.
	Vault *VaultKVClient
}

// ResolveBytes resolves ref. The returned slice belongs to the caller, who
// must Zero it when done.
func (r *RefResolver) ResolveBytes(ctx context.Context, ref string) ([]byte, error) {
	ref = strings.TrimSpace(ref)
	scheme, rest, ok := strings.Cut(ref, "://")
	if !ok {
		return nil, fmt.Errorf("secrets: %q is not a secret reference", ref)
	}
	switch strings.ToLower(scheme) {
	case SchemeEnv:
		if rest == "" {
			return nil, errors.New("secrets: env ref names no variable")
		}
		var v string
		var ok bool
		if r.Getenv != nil {
			v = r.Getenv(rest)
			ok = v != ""
		} else {
			v, ok = os.LookupEnv(rest)
		}
		if !ok {
			return nil, fmt.Errorf("secrets: environment variable %s is not set", rest)
		}
		return []byte(v), nil
	case SchemeVault:
		if r.Vault == nil {
			return nil, errors.New("secrets: vault ref used but no Vault client is configured")
		}
		body, field, _ := strings.Cut(rest, "#")
		body = strings.Trim(body, "/")
		mount, path, ok := strings.Cut(body, "/")
		if !ok || mount == "" || path == "" {
			return nil, fmt.Errorf("secrets: vault ref %q needs <mount>/<path>", ref)
		}
		return r.Vault.Read(ctx, mount, path, field)
	default:
		return nil, fmt.Errorf("secrets: unsupported secret scheme %q", scheme)
	}
}

// ResolveSecretRefs replaces every vault:// and env:// reference inside s.
// A value that is exactly one reference is replaced whole; otherwise every
// "${ref}" segment is expanded. Intermediates are zeroed after use.
func ResolveSecretRefs(ctx context.Context, r BytesResolver, s string) (string, error) {
	if r == nil || !IsSecretRef(s) {
		return s, nil
	}
	// Whole-value form.
	if isSingleRef(s) {
		return resolveOne(ctx, r, s)
	}
	var out strings.Builder
	rest := s
	for {
		i := strings.Index(rest, "${")
		if i < 0 {
			out.WriteString(rest)
			return out.String(), nil
		}
		j := strings.Index(rest[i+2:], "}")
		if j < 0 {
			out.WriteString(rest)
			return out.String(), nil
		}
		seg := rest[i+2 : i+2+j]
		out.WriteString(rest[:i])
		if IsSecretRef(seg) {
			v, err := resolveOne(ctx, r, seg)
			if err != nil {
				return "", err
			}
			out.WriteString(v)
		} else {
			out.WriteString("${" + seg + "}")
		}
		rest = rest[i+2+j+1:]
	}
}

func isSingleRef(s string) bool {
	t := strings.TrimSpace(s)
	if strings.ContainsAny(t, " \t\n") {
		return false
	}
	scheme, _, ok := strings.Cut(t, "://")
	if !ok {
		return false
	}
	return strings.EqualFold(scheme, SchemeVault) || strings.EqualFold(scheme, SchemeEnv)
}

// resolveOne resolves a single reference and zeroes the resolver's buffer
// right after the value has been copied into a string.
func resolveOne(ctx context.Context, r BytesResolver, ref string) (string, error) {
	b, err := r.ResolveBytes(ctx, ref)
	if err != nil {
		return "", err
	}
	defer Zero(b)
	return string(b), nil
}

// VaultRefResolverFromEnv builds a RefResolver from the process environment.
// It returns a resolver with a nil Vault client when VAULT_ADDR is unset, so
// env:// refs still work and vault:// refs fail closed with a clear message.
func VaultRefResolverFromEnv() *RefResolver {
	r := &RefResolver{}
	addr := os.Getenv("VAULT_ADDR")
	if addr == "" {
		return r
	}
	c, err := NewVaultKVClient(VaultKVConfig{
		Address:   addr,
		Token:     os.Getenv("VAULT_TOKEN"),
		TokenFile: os.Getenv("VAULT_TOKEN_FILE"),
		Namespace: os.Getenv("VAULT_NAMESPACE"),
	})
	if err != nil {
		return r
	}
	r.Vault = c
	return r
}
