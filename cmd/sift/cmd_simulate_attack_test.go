package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/adversary"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func TestSimulateAttackCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SIFT_HOME", home)
	// One explicit authorization: loopback target, ticket TICKET-1.
	pol := authz.DefaultPolicy()
	pol.Rules = []authz.Rule{{Pattern: "127.0.0.1", Approver: "ciso", Ref: "TICKET-1"}}
	rawPolicy, err := json.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "authz.json"), rawPolicy, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIFT_ENVIRONMENT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/api/account">account</a>`)
			return
		}
		fmt.Fprint(w, `{"account":"ACC-1","balance":10}`)
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "report.json")
	htmlOut := filepath.Join(t.TempDir(), "report.html")
	res := runCLIInProcess(t, "simulate-attack",
		"--target", srv.URL,
		"--authorized", "TICKET-1",
		"--auth-a", "Bearer alice", "--auth-b", "Bearer bob",
		"--out", out, "--html", htmlOut)
	if res.code != 0 {
		t.Fatalf("simulate-attack: code %d stderr=%s", res.code, res.stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep adversary.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Signature == "" || rep.PublicKey == "" {
		t.Fatalf("report is not sealed: %+v", rep)
	}
	if err := rep.VerifySeal(rep.PublicKey); err != nil {
		t.Fatalf("seal does not verify: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	if _, err := os.Stat(htmlOut); err != nil {
		t.Fatalf("HTML report missing: %v", err)
	}

	// The authorization reference is mandatory.
	res = runCLIInProcess(t, "simulate-attack", "--target", srv.URL)
	if res.code == 0 {
		t.Fatal("ran without an authorization reference")
	}
}
