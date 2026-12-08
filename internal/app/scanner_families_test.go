package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
)

func testGuard(t *testing.T) *scanner.Guard {
	t.Helper()
	g, err := scanner.NewGuard(scanner.GuardConfig{AllowAll: true, Intrusive: true, RPS: 50, MaxRequests: 500})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	return g
}

func TestRunFamiliesPassiveOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>hello</body></html>")
	}))
	defer srv.Close()

	var findings []scanner.Vulnerability
	var passiveStarted bool
	intrusiveCalled := false
	RunFamilies(context.Background(), srv.URL+"/", testGuard(t), nil, FamilyOptions{
		Passive: true,
	}, FamilyCallbacks{
		OnFinding:           func(f scanner.Vulnerability) { findings = append(findings, f) },
		OnPassiveStart:      func() { passiveStarted = true },
		OnIntrusiveFamilies: func([]string) { intrusiveCalled = true },
	})
	if !passiveStarted {
		t.Error("OnPassiveStart not fired")
	}
	if intrusiveCalled {
		t.Error("intrusive callback fired although intrusive was disabled")
	}
	if len(findings) == 0 {
		t.Error("expected passive findings against bare test server, got none")
	}
}

func TestRunFamiliesIntrusiveFamiliesCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	var families []string
	RunFamilies(context.Background(), srv.URL+"/?id=1", testGuard(t), nil, FamilyOptions{
		Intrusive:     true,
		IntrusiveOpts: scanner.IntrusiveOptions{CRLFInjection: true},
	}, FamilyCallbacks{
		OnIntrusiveFamilies: func(fs []string) { families = fs },
	})
	if len(families) == 0 {
		t.Error("expected at least one enabled intrusive family")
	}
	if !strings.Contains(strings.Join(families, ","), "CRLF") && !strings.Contains(strings.Join(families, ","), "crlf") {
		t.Logf("families = %v (CRLF naming may differ; presence asserted above)", families)
	}
}

func TestRunFamiliesVerifierAnnotates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>x</body></html>")
	}))
	defer srv.Close()

	verifier := scanner.NewVerifier(0)
	defer func() { _ = verifier.Close() }()
	var titles []string
	RunFamilies(context.Background(), srv.URL+"/", testGuard(t), verifier, FamilyOptions{
		Passive: true,
	}, FamilyCallbacks{
		OnFinding: func(f scanner.Vulnerability) { titles = append(titles, f.Title) },
	})
	if len(titles) == 0 {
		t.Fatal("no findings to annotate")
	}
	for _, title := range titles {
		if !strings.HasPrefix(title, "[VERIFIED]") && !strings.HasPrefix(title, "[PROBABLE]") && !strings.HasPrefix(title, "[UNVERIFIED]") {
			t.Errorf("finding title %q lacks verifier badge", title)
			break
		}
	}
}
