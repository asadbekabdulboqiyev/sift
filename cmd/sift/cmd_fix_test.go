package main

// cmd_fix_test.go - the `Sift fix` CLI through the real dispatch: report-driven
// rule selection, patch + proof output, --apply, and --create-pr against a
// local API mock.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

// fixRepo creates a small vulnerable repository.
func fixRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"main.go": `package bank

import (
	"crypto/tls"
	"database/sql"
)

func handler(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = " + id)
	_ = &tls.Config{InsecureSkipVerify: true}
}
`,
		"app.js": "const express = require('express');\nconst app = express();\napp.use(cors());\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixReport(t *testing.T, dir string, findings ...map[string]any) string {
	t.Helper()
	raw := map[string]any{"findings": findings}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFixCLIPatchAndProof(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	repo := fixRepo(t)
	report := fixReport(t, t.TempDir(), map[string]any{"title": "SQL injection in /users", "severity": "high"})
	work := t.TempDir()
	patchPath := filepath.Join(work, "remediation.patch")
	proofPath := filepath.Join(work, "remediation.proof.json")

	res := runCLIInProcess(t, "fix", "--repo", repo, "--report", report,
		"--out", patchPath, "--proof", proofPath, "--key", filepath.Join(work, "key.pem"))
	if res.code != 0 {
		t.Fatalf("fix exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "go/sql-concat") {
		t.Errorf("stdout does not name the selected rule: %s", res.stdout)
	}
	patch, err := os.ReadFile(patchPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(patch), "diff --git a/main.go b/main.go") ||
		!strings.Contains(string(patch), `db.Query("SELECT * FROM users WHERE id = ?", id)`) {
		t.Fatalf("patch:\n%s", patch)
	}
	proof, err := remediate.LoadProof(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := remediate.VerifyProof(proof, patch); err != nil {
		t.Fatalf("proof: %v", err)
	}
	// Without --apply the repository is untouched.
	raw, _ := os.ReadFile(filepath.Join(repo, "main.go"))
	if strings.Contains(string(raw), "id = ?") {
		t.Fatal("the repository was modified without --apply")
	}

	// --apply writes the fix; a second run finds nothing left.
	res = runCLIInProcess(t, "fix", "--repo", repo, "--report", report, "--apply",
		"--out", patchPath, "--proof", proofPath, "--key", filepath.Join(work, "key.pem"))
	if res.code != 0 {
		t.Fatalf("apply exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	raw, _ = os.ReadFile(filepath.Join(repo, "main.go"))
	if !strings.Contains(string(raw), `db.Query("SELECT * FROM users WHERE id = ?", id)`) {
		t.Fatalf("main.go was not fixed:\n%s", raw)
	}
	res = runCLIInProcess(t, "fix", "--repo", repo, "--report", report,
		"--out", patchPath, "--proof", proofPath, "--key", filepath.Join(work, "key.pem"))
	if res.code != 0 || !strings.Contains(res.stdout, "nothing to patch") {
		t.Fatalf("second run: exit %d, stdout %s", res.code, res.stdout)
	}
}

func TestFixCLISelectsHeaderRules(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	repo := fixRepo(t)
	report := fixReport(t, t.TempDir(), map[string]any{"title": "Missing CORS origin restriction", "description": "wildcard cors"})
	work := t.TempDir()
	res := runCLIInProcess(t, "fix", "--repo", repo, "--report", report,
		"--out", filepath.Join(work, "p.patch"), "--proof", filepath.Join(work, "p.json"), "--key", filepath.Join(work, "k.pem"))
	if res.code != 0 {
		t.Fatalf("exit %d: %s%s", res.code, res.stdout, res.stderr)
	}
	patch, _ := os.ReadFile(filepath.Join(work, "p.patch"))
	if !strings.Contains(string(patch), "ALLOWED_ORIGIN") {
		t.Fatalf("the CORS rule did not fire:\n%s", patch)
	}
}

func TestFixCLIRejectsUnusableReports(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	repo := fixRepo(t)
	work := t.TempDir()
	args := func(report string) []string {
		return []string{"fix", "--repo", repo, "--report", report,
			"--out", filepath.Join(work, "p.patch"), "--proof", filepath.Join(work, "p.json"), "--key", filepath.Join(work, "k.pem")}
	}

	bad := filepath.Join(work, "bad.json")
	if err := os.WriteFile(bad, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCLIInProcess(t, args(bad)...); res.code == 0 {
		t.Fatal("invalid JSON report accepted")
	}

	empty := fixReport(t, work)
	if res := runCLIInProcess(t, args(empty)...); res.code == 0 || !strings.Contains(res.stderr, "no findings") {
		t.Fatalf("empty report: exit %d, stderr %s", res.code, res.stderr)
	}

	unmatched := fixReport(t, work, map[string]any{"title": "Something entirely unrelated"})
	if res := runCLIInProcess(t, args(unmatched)...); res.code == 0 || !strings.Contains(res.stderr, "do not select any fix rule") {
		t.Fatalf("unmatched report: exit %d, stderr %s", res.code, res.stderr)
	}

	if res := runCLIInProcess(t, "fix", "--repo", repo); res.code == 0 {
		t.Fatal("missing --report accepted")
	}
}

func TestFixCLICreatePR(t *testing.T) {
	t.Setenv("SIFT_HOME", t.TempDir())
	repo := fixRepo(t)
	report := fixReport(t, t.TempDir(), map[string]any{"title": "SQL injection"})
	work := t.TempDir()

	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/bank":
			_, _ = io.WriteString(w, `{"default_branch":"main"}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/ref/heads/"):
			_, _ = io.WriteString(w, `{"object":{"sha":"base123"}}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/contents/"):
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"html_url":"https://github.example/acme/bank/pull/9","number":9}`)
		default:
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"message":"unexpected"}`)
		}
	}))
	defer srv.Close()

	res := runCLIInProcess(t, "fix", "--repo", repo, "--report", report, "--create-pr",
		"--provider", "github", "--remote", "acme/bank", "--token", "tok", "--api-base", srv.URL,
		"--branch", "sift-fix-test", "--title", "fix: test",
		"--out", filepath.Join(work, "p.patch"), "--proof", filepath.Join(work, "p.json"), "--key", filepath.Join(work, "k.pem"))
	if res.code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "https://github.example/acme/bank/pull/9") {
		t.Fatalf("PR URL not printed: %s", res.stdout)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{"POST /repos/acme/bank/git/refs", "PUT /repos/acme/bank/contents/main.go", "POST /repos/acme/bank/pulls"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %s in:\n%s", want, joined)
		}
	}

	// No token: a clear error, no requests.
	res = runCLIInProcess(t, "fix", "--repo", repo, "--report", report, "--create-pr",
		"--provider", "gitlab", "--remote", "acme/bank",
		"--out", filepath.Join(work, "p2.patch"), "--proof", filepath.Join(work, "p2.json"), "--key", filepath.Join(work, "k.pem"))
	if res.code == 0 || !strings.Contains(res.stderr, "no token") {
		t.Fatalf("missing token: exit %d, stderr %s", res.code, res.stderr)
	}
}
