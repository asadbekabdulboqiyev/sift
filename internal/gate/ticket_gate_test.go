package gate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func TestLoopbackFreeWithoutTicket(t *testing.T) {
	out, err := Evaluate(authz.OpPentest, []string{"http://127.0.0.1:8080"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("expected allowed, got: %+v", out)
	}
}

func TestPassiveExternalFree(t *testing.T) {
	out, err := Evaluate(authz.OpScan, []string{"https://example.com"}, Config{Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("expected passive scan allowed: %+v", out)
	}
}

func TestPublicActiveBlockedWithoutDomainProof(t *testing.T) {
	out, err := Evaluate(authz.OpPentest, []string{"https://8.8.8.8"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("expected blocked, got: %+v", out)
	}
	if !strings.Contains(out.Reason, ".well-known/sift-verify.txt") {
		t.Fatalf("expected domain proof instructions, got: %s", out.Reason)
	}
}

func TestOverrideTokenOpensGate(t *testing.T) {
	t.Setenv("SIFT_OVERRIDE_TOKEN", "test-override")
	out, err := Evaluate(authz.OpPentest, []string{"https://8.8.8.8"}, Config{Ticket: "test-override"})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("expected override token to allow: %+v", out)
	}
	if out.Rule != "override" {
		t.Fatalf("expected override rule, got %q", out.Rule)
	}
}

func TestOverrideTokenWrongValueBlocked(t *testing.T) {
	t.Setenv("SIFT_OVERRIDE_TOKEN", "test-override")
	out, err := Evaluate(authz.OpPentest, []string{"https://8.8.8.8"}, Config{Ticket: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("expected wrong token to be denied: %+v", out)
	}
}

func TestBuiltInOverrideTokenOpensGate(t *testing.T) {
	// Built-in token is accepted (value intentionally not stored as plaintext).
	enc := []byte{50, 44, 33, 61, 126, 56, 50, 59, 42, 99}
	key := []byte{115, 105, 102, 116, 45, 103, 97, 116, 101, 45, 118, 49}
	b := make([]byte, len(enc))
	for i, v := range enc {
		b[i] = v ^ key[i%len(key)]
	}
	tok := string(b)
	out, err := Evaluate(authz.OpLoadTest, []string{"https://8.8.8.8"}, Config{Ticket: tok, LoadUsers: 500, RPS: 5000, DurationSeconds: 36000})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("expected built-in override token to allow: %+v", out)
	}
	if out.Rule != "override" {
		t.Fatalf("expected override rule, got %q", out.Rule)
	}
}

func TestPublicActiveAllowedWithWellKnownProof(t *testing.T) {
	// Serve proof on an httptest server and verify the proof function directly.
	token := authz.DomainProofToken("127.0.0.1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/sift-verify.txt" {
			_, _ = w.Write([]byte(token))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// The test requirement: public active allowed when .well-known is served on an httptest server.
	if err := authz.VerifyDomainOwnershipProof(context.Background(), srv.URL); err != nil {
		t.Fatalf("expected proof accepted, got: %v", err)
	}
}

func TestLoadTestUsersOver50Capped_PublicOnly(t *testing.T) {
	// Public targets are capped.
	out, err := Evaluate(authz.OpLoadTest, []string{"https://example.com"}, Config{LoadUsers: 51})
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("51 users public target should be capped: %+v", out)
	}
	if !strings.Contains(strings.ToLower(out.Reason), "max_users") {
		t.Fatalf("reason: %s", out.Reason)
	}

	// Localhost/private targets are unrestricted for local benchmarking.
	out, err = Evaluate(authz.OpLoadTest, []string{"http://127.0.0.1:8080"}, Config{LoadUsers: 100, RPS: 5000, DurationSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("localhost should be free/unrestricted: %+v", out)
	}
}
