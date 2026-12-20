package fapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func hasKind(fs []Finding, kind string) bool {
	for _, f := range fs {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// TestCorpusAuditTokenBenignAndMalicious is the offline JWT corpus: every
// hostile header shape must be reported, and ordinary RS256/strong-secret
// tokens must stay clean.
func TestCorpusAuditTokenBenignAndMalicious(t *testing.T) {
	t.Parallel()
	exp := time.Now().Add(time.Hour).Unix()
	cases := []struct {
		name   string
		tok    string
		want   []string
		absent []string
	}{
		{name: "alg-none", tok: encodeJSON(map[string]any{"alg": "none", "typ": "JWT"}) + "." + encodeJSON(map[string]any{"sub": "a", "exp": exp}) + ".", want: []string{"alg-none"}},
		{name: "alg-none-uppercase", tok: encodeJSON(map[string]any{"alg": "NONE", "typ": "JWT"}) + "." + encodeJSON(map[string]any{"sub": "a", "exp": exp}) + ".", want: []string{"alg-none"}},
		{name: "hs256", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"alg-hs"}},
		{name: "rs256", tok: encodeJSON(map[string]any{"alg": "RS256", "typ": "JWT"}) + "." + encodeJSON(map[string]any{"sub": "a", "exp": exp}) + ".c2ln", absent: []string{"alg-none", "alg-hs"}},
		{name: "no-typ", tok: hs256(map[string]any{"alg": "HS256"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"no-typ"}},
		{name: "kid-traversal", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "../../etc/passwd"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"kid-injection-vector"}},
		{name: "kid-sqli", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "' OR '1'='1"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"kid-injection-vector"}},
		{name: "kid-normal", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "key-2026-01"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), absent: []string{"kid-injection-vector"}},
		{name: "jku", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT", "jku": "https://evil.example/jwks.json"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"external-key-reference"}},
		{name: "x5u", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT", "x5u": "https://evil.example/cert.pem"}, map[string]any{"sub": "a", "exp": exp}, "not-in-dict-xyz-123"), want: []string{"external-key-reference"}},
		{name: "expired", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "a", "exp": time.Now().Add(-time.Hour).Unix()}, "not-in-dict-xyz-123"), want: []string{"expired-token"}},
		{name: "no-exp", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "a"}, "not-in-dict-xyz-123"), want: []string{"missing-exp"}},
		{name: "weak-secret", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "a", "exp": exp}, "secret"), want: []string{"weak-hmac-secret"}},
		{name: "strong-secret", tok: hs256(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "a", "exp": exp}, "s3cr3t-high-entropy-value"), absent: []string{"weak-hmac-secret"}},
		{name: "malformed", tok: "not-a-jwt", want: []string{"malformed-jwt"}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := AuditToken(tc.tok)
			for _, k := range tc.want {
				if !hasKind(fs, k) {
					t.Fatalf("missing %q: %+v", k, fs)
				}
			}
			for _, k := range tc.absent {
				if hasKind(fs, k) {
					t.Fatalf("unexpected %q: %+v", k, fs)
				}
			}
		})
	}
}

// TestCorpusLiveAcceptance is the live corpus: forged tokens are only reported
// when the server really hands back resource data, never for 2xx-with-empty,
// 2xx-with-auth-error, or an endpoint that is unprotected anyway.
func TestCorpusLiveAcceptance(t *testing.T) {
	t.Parallel()
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	resource := `{"account":"acct-1","balance":100}`

	// rejectUnauth makes the endpoint behave like a protected API: no bearer
	// token -> 401, anything else -> the case's answer.
	withAuth := func(answer func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			answer(w, r)
		}
	}
	writeJSON := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}

	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    []string
		absent  []string
		note    string
	}{
		{
			name:    "accept-any-token-with-body",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, resource) }),
			want:    []string{"alg-none-accepted", "kid-sqli-accepted", "kid-traversal-accepted"},
		},
		{
			name: "reject-forged",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+genuine {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				writeJSON(w, resource)
			}),
			absent: []string{"alg-none-accepted", "kid-sqli-accepted", "kid-traversal-accepted"},
		},
		{
			name:    "accept-200-empty-body",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			absent:  []string{"alg-none-accepted", "kid-sqli-accepted", "kid-traversal-accepted"},
		},
		{
			name:    "accept-200-auth-error-body",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, `{"error":"unauthorized"}`) }),
			absent:  []string{"alg-none-accepted", "kid-sqli-accepted", "kid-traversal-accepted"},
		},
		{
			name: "unprotected-endpoint",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, resource)
			},
			absent: []string{"alg-none-accepted", "kid-sqli-accepted", "kid-traversal-accepted"},
			note:   "not protected",
		},
		{
			name: "jku-500-with-fetch-evidence",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) {
				auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				h, _, _, ok := splitJWT(auth)
				if ok {
					if hdr, err := decodeJSON(h); err == nil && hdr["jku"] != nil {
						http.Error(w, "jwks fetch failed: connection refused", http.StatusInternalServerError)
						return
					}
				}
				writeJSON(w, resource)
			}),
			want: []string{"jku-fetched"},
		},
		{
			name: "jku-500-generic-error",
			handler: withAuth(func(w http.ResponseWriter, r *http.Request) {
				auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				h, _, _, ok := splitJWT(auth)
				if ok {
					if hdr, err := decodeJSON(h); err == nil && hdr["jku"] != nil {
						http.Error(w, "internal error", http.StatusInternalServerError)
						return
					}
				}
				writeJSON(w, resource)
			}),
			absent: []string{"jku-fetched"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			rep, err := Scan(context.Background(), Config{Token: genuine, ProtectedURL: srv.URL, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			for _, k := range tc.want {
				if !rep.Has(k) {
					t.Fatalf("missing %q: %+v (notes %v)", k, rep.Findings, rep.Notes)
				}
			}
			for _, k := range tc.absent {
				if rep.Has(k) {
					t.Fatalf("unexpected %q: %+v", k, rep.Findings)
				}
			}
			if tc.note != "" {
				joined := strings.Join(rep.Notes, " | ")
				if !strings.Contains(joined, tc.note) {
					t.Fatalf("notes %q do not contain %q", joined, tc.note)
				}
			}
		})
	}
}

// TestCorpusReportJSONStable keeps the wire shape deterministic for the CLI.
func TestCorpusReportJSONStable(t *testing.T) {
	t.Parallel()
	rep := &Report{Probes: 3, Findings: []Finding{{Kind: "alg-none", Severity: "high", Title: "t", Evidence: "e"}}, Notes: []string{"n"}}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, f := range back.Findings {
		kinds = append(kinds, f.Kind)
	}
	sort.Strings(kinds)
	if len(kinds) != 1 || kinds[0] != "alg-none" || back.Probes != 3 {
		t.Fatalf("round-trip = %+v", back)
	}
}
