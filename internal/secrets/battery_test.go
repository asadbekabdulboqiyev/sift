package secrets

// battery_test.go - pins the memory-hygiene and Vault-client contracts:
// zeroing, path escaping, token precedence and the bounded response reader.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestZeroWipesEveryByte: Zero is the wipe called on every resolved secret,
// so it must clear all bytes and tolerate empty slices.
func TestZeroWipesEveryByte(t *testing.T) {
	b := []byte{0, 1, 2, 255, 7}
	Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Errorf("byte %d = %d after Zero", i, v)
		}
	}
	Zero(nil)
	Zero([]byte{})
}

// TestEscapePathEscapesEverySegment: slashes stay path separators, each
// segment is escaped, and the ends are trimmed.
func TestEscapePathEscapesEverySegment(t *testing.T) {
	cases := map[string]string{
		"a/b c":  "a/b%20c",
		"/a/b/":  "a/b",
		"":       "",
		"a//b":   "a//b",
		"app/db": "app/db",
		"a?b=c":  "a%3Fb=c",
	}
	for in, want := range cases {
		if got := escapePath(in); got != want {
			t.Errorf("escapePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestVaultKVClientTokenSources: an explicit token wins, the token file is
// trimmed, and having neither is a named error rather than an unauthenticated
// request.
func TestVaultKVClientTokenSources(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		_, _ = w.Write([]byte(`{"data":{"data":{"value":"v"}}}`))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name string
		cfg  VaultKVConfig
		want string
	}{
		{"explicit token wins", VaultKVConfig{Address: srv.URL, Token: "explicit", TokenFile: tokenFile}, "explicit"},
		{"token file is trimmed", VaultKVConfig{Address: srv.URL, TokenFile: tokenFile}, "from-file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotToken = ""
			c, err := NewVaultKVClient(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Read(context.Background(), "secret", "app", "value"); err != nil {
				t.Fatal(err)
			}
			if gotToken != tc.want {
				t.Errorf("X-Vault-Token = %q, want %q", gotToken, tc.want)
			}
		})
	}

	t.Run("no token at all", func(t *testing.T) {
		c, err := NewVaultKVClient(VaultKVConfig{Address: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(context.Background(), "secret", "app", "value"); err == nil || !strings.Contains(err.Error(), "token") {
			t.Errorf("Read without a token = %v", err)
		}
	})

	t.Run("unreadable token file", func(t *testing.T) {
		c, err := NewVaultKVClient(VaultKVConfig{Address: srv.URL, TokenFile: filepath.Join(dir, "absent")})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(context.Background(), "secret", "app", "value"); err == nil || !strings.Contains(err.Error(), "token file") {
			t.Errorf("Read with a missing token file = %v", err)
		}
	})
}

// TestVaultKVClientReadRejectsIncompleteRef: a mount or path is required
// before any request is made.
func TestVaultKVClientReadRejectsIncompleteRef(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	c, err := NewVaultKVClient(VaultKVConfig{Address: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{{"", "app"}, {"secret", ""}, {"", ""}} {
		if _, err := c.Read(context.Background(), tc[0], tc[1], "f"); err == nil {
			t.Errorf("Read(%q, %q) succeeded", tc[0], tc[1])
		}
	}
	if hits != 0 {
		t.Errorf("%d requests were sent for incomplete refs", hits)
	}
}

// TestVaultKVClientReadDecodesAndBounds: string fields come back raw,
// non-strings as their JSON, the namespace header is forwarded, and every
// failure mode is an error - including an oversized body.
func TestVaultKVClientReadDecodesAndBounds(t *testing.T) {
	var gotNS string
	cases := []struct {
		name    string
		handler http.HandlerFunc
		field   string
		want    string
		wantErr string
	}{
		{
			name: "string field",
			handler: func(w http.ResponseWriter, r *http.Request) {
				gotNS = r.Header.Get("X-Vault-Namespace")
				_, _ = w.Write([]byte(`{"data":{"data":{"password":"s3cr3t"}}}`))
			},
			field: "password", want: "s3cr3t",
		},
		{
			name: "non-string field keeps its JSON",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"data":{"data":{"port":8080}}}`))
			},
			field: "port", want: "8080",
		},
		{
			name: "missing field",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"data":{"data":{"other":"x"}}}`))
			},
			field: "password", wantErr: `has no field "password"`,
		},
		{
			name: "http error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			field: "password", wantErr: "HTTP 500",
		},
		{
			name: "bad json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{`))
			},
			field: "password", wantErr: "decode vault response",
		},
		{
			name: "oversized body",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(make([]byte, maxSecretBody+1))
			},
			field: "password", wantErr: "too large",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c, err := NewVaultKVClient(VaultKVConfig{Address: srv.URL, Token: "t", Namespace: "team-a"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Read(context.Background(), "secret", "app/db", tc.field)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Read = %q, %v; want an error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || string(got) != tc.want {
				t.Errorf("Read = %q, %v; want %q", got, err, tc.want)
			}
			if gotNS != "team-a" {
				t.Errorf("X-Vault-Namespace = %q, want team-a", gotNS)
			}
		})
	}
}
