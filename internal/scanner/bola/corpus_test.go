package bola

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// principalResp is one principal's canned response in the corpus.
type principalResp struct {
	status int
	body   string
}

// bolaCorpusCase drives one differential request: A (baseline), B (second
// user) and U (unauthenticated).
type bolaCorpusCase struct {
	name    string
	method  string
	path    string
	a, b, u principalResp
	want    []string // expected finding kinds, sorted
}

func findingKinds(fs []Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, f := range fs {
		if _, ok := seen[f.Kind]; ok {
			continue
		}
		seen[f.Kind] = struct{}{}
		out = append(out, f.Kind)
	}
	sort.Strings(out)
	return out
}

func kindsEqual(a, b []string) bool {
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

// TestCorpusBenignAndMalicious proves zero false positives on public/static
// endpoints and shared generic payloads, and full recall on real BOLA, BFLA
// and unauthenticated exposures.
func TestCorpusBenignAndMalicious(t *testing.T) {
	t.Parallel()
	alice := `{"id":1001,"owner":"alice","account":"ACC-ALICE-001","iban":"DE89ALICE0001","balance":1250.5,"email":"alice@example.com"}`
	bob := `{"id":2002,"owner":"bob","account":"ACC-BOB-002","iban":"DE89BOB0002","balance":33,"email":"bob@example.com"}`
	aliceV2 := `{"id":1001,"owner":"alice","account":"ACC-ALICE-001","iban":"DE89ALICE0001","balance":1250.5,"email":"alice@example.com","request_id":"r2"}`
	aliceV1 := `{"id":1001,"owner":"alice","account":"ACC-ALICE-001","iban":"DE89ALICE0001","balance":1250.5,"email":"alice@example.com","request_id":"r1"}`
	unauth := principalResp{status: http.StatusUnauthorized, body: `{"error":"unauthorized"}`}

	cases := []bolaCorpusCase{
		// --- benign: public/static endpoints ---
		{name: "health-public", path: "/health", a: principalResp{200, `{"status":"ok"}`}, b: principalResp{200, `{"status":"ok"}`}, u: principalResp{200, `{"status":"ok"}`}},
		{name: "status-public", path: "/api/status", a: principalResp{200, `{"status":"ok","uptime":123}`}, b: principalResp{200, `{"status":"ok","uptime":123}`}, u: principalResp{200, `{"status":"ok","uptime":123}`}},
		{name: "rates-public-identity-fields", path: "/rates", a: principalResp{200, `{"id":"usd","name":"US Dollar","rate":12500}`}, b: principalResp{200, `{"id":"usd","name":"US Dollar","rate":12500}`}, u: principalResp{200, `{"id":"usd","name":"US Dollar","rate":12500}`}},
		{name: "public-tree", path: "/public/fx/ticker", a: principalResp{200, `{"symbol":"USD/UZS","rate":12500}`}, b: principalResp{200, `{"symbol":"USD/UZS","rate":12500}`}, u: principalResp{200, `{"symbol":"USD/UZS","rate":12500}`}},
		{name: "static-js", path: "/assets/app.js", a: principalResp{200, `var x=1;`}, b: principalResp{200, `var x=1;`}, u: principalResp{200, `var x=1;`}},
		{name: "favicon", path: "/favicon.ico", a: principalResp{200, "icon-bytes"}, b: principalResp{200, "icon-bytes"}, u: principalResp{200, "icon-bytes"}},

		// --- benign: authenticated endpoints behaving correctly ---
		{name: "own-profile", path: "/api/profile", a: principalResp{200, alice}, b: principalResp{200, bob}, u: unauth},
		{name: "b-forbidden", path: "/api/accounts/2", a: principalResp{200, alice}, b: principalResp{403, `{"error":"forbidden"}`}, u: unauth},
		{name: "generic-ok-shared", path: "/api/ping", a: principalResp{200, `{"ok":true}`}, b: principalResp{200, `{"ok":true}`}, u: principalResp{200, `{"ok":true}`}},
		{name: "search-shared", path: "/api/search", a: principalResp{200, `{"results":[{"name":"branch-1"}]}`}, b: principalResp{200, `{"results":[{"name":"branch-1"}]}`}, u: principalResp{200, `{"results":[{"name":"branch-1"}]}`}},
		{name: "config-shared", path: "/api/config", a: principalResp{200, `{"version":"1.2.3","region":"uz"}`}, b: principalResp{200, `{"version":"1.2.3","region":"uz"}`}, u: principalResp{200, `{"version":"1.2.3","region":"uz"}`}},
		{name: "b-different-object", path: "/api/accounts/me", a: principalResp{200, alice}, b: principalResp{200, bob}, u: unauth},
		{name: "admin-forbidden-for-b", method: http.MethodDelete, path: "/admin/users/42", a: principalResp{200, `{"ok":true}`}, b: principalResp{403, `{"error":"forbidden"}`}, u: unauth},
		{name: "a-unauthorized", path: "/api/accounts/9", a: principalResp{401, `{"error":"unauthorized"}`}, b: principalResp{200, bob}, u: unauth},
		{name: "login-page", path: "/login", a: principalResp{200, `{"message":"login"}`}, b: principalResp{200, `{"message":"login"}`}, u: principalResp{200, `{"message":"login"}`}},

		// --- malicious: true positives ---
		{name: "bola-same-object", path: "/api/accounts/1", a: principalResp{200, alice}, b: principalResp{200, alice}, u: unauth, want: []string{"bola"}},
		{name: "bola-volatile-only", path: "/api/accounts/3", a: principalResp{200, aliceV1}, b: principalResp{200, aliceV2}, u: unauth, want: []string{"bola"}},
		{name: "bola-u-500", path: "/api/accounts/4", a: principalResp{200, alice}, b: principalResp{200, alice}, u: principalResp{500, `{"error":"boom"}`}, want: []string{"bola"}},
		{name: "bola-u-different", path: "/api/accounts/5", a: principalResp{200, alice}, b: principalResp{200, alice}, u: principalResp{200, `{"message":"welcome"}`}, want: []string{"bola"}},
		{name: "unauth-not-bola", path: "/api/accounts/6", a: principalResp{200, alice}, b: principalResp{200, alice}, u: principalResp{200, alice}, want: []string{"unauth"}},
		{name: "bfla-admin", method: http.MethodDelete, path: "/admin/users/42", a: principalResp{200, `{"ok":true,"role":"admin-action"}`}, b: principalResp{200, `{"ok":true}`}, u: unauth, want: []string{"bfla"}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var resp principalResp
				switch r.Header.Get("Authorization") {
				case "Bearer token-a":
					resp = tc.a
				case "Bearer token-b":
					resp = tc.b
				default:
					resp = tc.u
				}
				if resp.status == 0 {
					resp.status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(resp.status)
				_, _ = w.Write([]byte(resp.body))
			}))
			defer srv.Close()

			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			rep, err := Run(context.Background(), Config{
				BaseURL: srv.URL,
				UserA:   map[string]string{"Authorization": "Bearer token-a"},
				UserB:   map[string]string{"Authorization": "Bearer token-b"},
			}, []Request{{Method: method, Path: tc.path}})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			got := findingKinds(rep.Findings)
			if !kindsEqual(got, tc.want) {
				t.Fatalf("findings = %v, want %v (%+v)", got, tc.want, rep.Findings)
			}
		})
	}
}

// TestCorpusEvidenceNamesTheSignal keeps the report honest: a BOLA finding must
// say why, never a bare "suspicious".
func TestCorpusEvidenceNamesTheSignal(t *testing.T) {
	t.Parallel()
	alice := `{"id":1001,"owner":"alice","iban":"DE89ALICE0001","balance":1250.5}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(alice))
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{
		BaseURL: srv.URL,
		UserA:   map[string]string{"Authorization": "Bearer token-a"},
		UserB:   map[string]string{"Authorization": "Bearer token-b"},
	}, []Request{{Method: http.MethodGet, Path: "/api/accounts/1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Kind != "bola" {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	ev := strings.ToLower(rep.Findings[0].Evidence)
	if !strings.Contains(ev, "user a") && !strings.Contains(ev, "sensitive values") {
		t.Fatalf("evidence does not name the differential signal: %q", rep.Findings[0].Evidence)
	}
}
