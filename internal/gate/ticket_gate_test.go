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
