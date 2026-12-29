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
	if out.Rule != "local-free" {
		t.Fatalf("expected local-free rule, got %q", out.Rule)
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
	if out.Rule != "passive-free" {
		t.Fatalf("expected passive-free rule, got %q", out.Rule)
	}
}

func TestPublicActiveAllowedWithOperatorConfirmation(t *testing.T) {
	out, err := Evaluate(authz.OpPentest, []string{"https://8.8.8.8"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("expected allowed (operator confirmation model), got: %+v", out)
	}
	if out.Rule != "operator-confirmation" {
		t.Fatalf("expected operator-confirmation rule, got %q (%s)", out.Rule, out.Reason)
	}
}

func TestPublicLoadTestNotCapped(t *testing.T) {
	// External targets are no longer blocked by public rate caps.
	out, err := Evaluate(authz.OpLoadTest, []string{"https://example.com"}, Config{LoadUsers: 500, RPS: 5000, DurationSeconds: 36000})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("public target should not be blocked by caps: %+v", out)
	}

	// Localhost/private targets remain unrestricted for local benchmarking.
	out, err = Evaluate(authz.OpLoadTest, []string{"http://127.0.0.1:8080"}, Config{LoadUsers: 100, RPS: 5000, DurationSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Allowed {
		t.Fatalf("localhost should be free/unrestricted: %+v", out)
	}
}

func TestDomainProofHelperStillWorks(t *testing.T) {
	// Domain proof helper remains available (not a blocking gate).
	token := authz.DomainProofToken("127.0.0.1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/sift-verify.txt" {
			_, _ = w.Write([]byte(token))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	if err := authz.VerifyDomainOwnershipProof(context.Background(), srv.URL); err != nil {
		t.Fatalf("expected proof accepted, got: %v", err)
	}
}

func TestMetadataStillBlocked(t *testing.T) {
	out, err := Evaluate(authz.OpScan, []string{"http://169.254.169.254/latest/meta-data/"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Allowed {
		t.Fatalf("metadata endpoint must remain blocked: %+v", out)
	}
	if !strings.Contains(strings.ToLower(out.Reason), "metadata") {
		t.Fatalf("reason: %s", out.Reason)
	}
}
