package fapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// hs256 builds a signed token from header/payload maps.
func hs256(header, payload map[string]any, secret string) string {
	h := encodeJSON(header)
	p := encodeJSON(payload)
	return h + "." + p + "." + b64.EncodeToString(hmacSHA256(h+"."+p, secret))
}

func futureExp() map[string]any {
	return map[string]any{"alg": "HS256", "typ": "JWT"}
}

func TestAuditTokenWeakSecret(t *testing.T) {
	tok := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "secret")
	fs := AuditToken(tok)
	var kinds []string
	for _, f := range fs {
		kinds = append(kinds, f.Kind)
	}
	if !strings.Contains(strings.Join(kinds, ","), "weak-hmac-secret") {
		t.Fatalf("weak secret not reported: %v", kinds)
	}
	if weakSecret(tok) != "secret" {
		t.Fatalf("weakSecret = %q", weakSecret(tok))
	}
}

func TestAuditTokenKidAndExternalKey(t *testing.T) {
	tok := hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "../../etc/passwd", "jku": "https://evil.example/jwks.json"},
		map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "secret")
	fs := AuditToken(tok)
	joined := ""
	for _, f := range fs {
		joined += f.Kind + ","
	}
	if !strings.Contains(joined, "kid-injection-vector") || !strings.Contains(joined, "external-key-reference") {
		t.Fatalf("findings = %s", joined)
	}
}

func TestAuditTokenNoneAndExpired(t *testing.T) {
	none := b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		b64.EncodeToString([]byte(`{"exp":1}`)) + "."
	fs := AuditToken(none)
	joined := ""
	for _, f := range fs {
		joined += f.Kind + ","
	}
	if !strings.Contains(joined, "alg-none") || !strings.Contains(joined, "expired-token") {
		t.Fatalf("findings = %s", joined)
	}
}

func TestAuditTokenMalformed(t *testing.T) {
	if fs := AuditToken("not-a-jwt"); len(fs) == 0 || fs[0].Kind != "malformed-jwt" {
		t.Fatalf("findings = %+v", fs)
	}
}

// strictServer refuses every forged token, requires S256 PKCE and advertises
// DPoP + Idempotency-Key.
func strictServer(genuine string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+genuine {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"account":"acct-strict","balance":100}`))
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
			w.Header().Set("Location", "https://app.example/cb?error=invalid_request")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", "https://app.example/cb?code=ok")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/mutate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "OPTIONS, POST")
		w.Header().Set("Access-Control-Allow-Headers", "DPoP, Idempotency-Key, Content-Type")
		w.WriteHeader(http.StatusNoContent)
	})
	return httptest.NewServer(mux)
}

// laxServer accepts alg:none and kid-injected tokens, ignores PKCE and
// advertises no DPoP.
func laxServer(genuine string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		accept := func() {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":"acct-lax","balance":100}`))
		}
		if auth == genuine {
			accept()
			return
		}
		// Decode the header and accept anything that names a kid, is alg:none,
		// or asks for a jku.
		parts := strings.Split(auth, ".")
		if len(parts) < 2 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, _ := b64.DecodeString(parts[0])
		var h map[string]any
		_ = json.Unmarshal(raw, &h)
		if h["alg"] == "none" || h["kid"] != nil {
			accept()
			return
		}
		if h["jku"] != nil {
			http.Error(w, "jwks fetch failed: connection refused", http.StatusInternalServerError)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://app.example/cb?code=ok")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/mutate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "OPTIONS, POST")
		w.WriteHeader(http.StatusNoContent)
	})
	return httptest.NewServer(mux)
}

func TestScanStrictServer(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	srv := strictServer(genuine)
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{
		Token: genuine, ProtectedURL: srv.URL + "/protected",
		AuthorizationEndpoint: srv.URL + "/authorize",
		MutationEndpoint:      srv.URL + "/mutate",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"alg-none-accepted", "kid-traversal-accepted", "kid-sqli-accepted", "jku-fetched", "pkce-not-enforced", "pkce-plain-allowed", "dpop-not-advertised"} {
		if rep.Has(kind) {
			t.Errorf("strict server reported %q: %+v", kind, rep.Findings)
		}
	}
}

func TestScanLaxServer(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	srv := laxServer(genuine)
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{
		Token: genuine, ProtectedURL: srv.URL + "/protected",
		AuthorizationEndpoint: srv.URL + "/authorize",
		MutationEndpoint:      srv.URL + "/mutate",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"alg-none-accepted", "kid-traversal-accepted", "kid-sqli-accepted", "jku-fetched", "pkce-not-enforced", "pkce-plain-allowed", "dpop-not-advertised"} {
		if !rep.Has(kind) {
			t.Errorf("lax server did not report %q: %+v", kind, rep.Findings)
		}
	}
}

func TestScanWeakSecretForgeries(t *testing.T) {
	// The server verifies HS256 but accepts any identity and ignores exp.
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		h, p, sig, ok := splitJWT(auth)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, _ := b64.DecodeString(sig)
		if hmacEqual(raw, hmacSHA256(h+"."+p, "secret")) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":"acct-weak","balance":100}`))
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()
	rep, err := Scan(context.Background(), Config{Token: genuine, ProtectedURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WeakSecret != "secret" {
		t.Fatalf("weak secret = %q", rep.WeakSecret)
	}
	for _, kind := range []string{"weak-hmac-secret", "expired-accepted", "weak-secret-forgery"} {
		if !rep.Has(kind) {
			t.Errorf("missing %q: %+v", kind, rep.Findings)
		}
	}
}

func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
