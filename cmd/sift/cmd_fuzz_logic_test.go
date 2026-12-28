package main

// cmd_fuzz_logic_test.go - the `Sift fuzz-logic` CLI through the real
// dispatch: spec parsing, the authorization gate, dry-run and a live run
// against a local target.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const cliLogicSpec = `
openapi: 3.0.3
info: {title: CLI Bank, version: "1"}
security:
  - bearerAuth: []
paths:
  /auth/login:
    post:
      operationId: login
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {username: {type: string}, password: {type: string}}}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {type: object, properties: {access_token: {type: string}}}
  /users/register:
    post:
      operationId: register
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {username: {type: string}}}
      responses:
        "201":
          description: created
          content:
            application/json:
              schema: {type: object, properties: {id: {type: string}, account_id: {type: string}}}
  /accounts/{accountId}/transfer:
    post:
      operationId: transfer
      parameters:
        - {name: accountId, in: path, required: true, schema: {type: string}}
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {account_id: {type: string}, amount: {type: number}}}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {type: object, properties: {transaction_id: {type: string}}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`

// cliLogicServer is a bank target that validates every mutation.
func cliLogicServer(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	var tx atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"tok"}`)
	})
	mux.HandleFunc("/users/register", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":"u1","account_id":"acc-1"}`)
	})
	mux.HandleFunc("/accounts/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if !strings.Contains(r.URL.Path, "acc-1") {
			w.WriteHeader(400)
			return
		}
		var body struct {
			AccountID string  `json:"account_id"`
			Amount    float64 `json:"amount"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		if body.AccountID != "acc-1" || body.Amount <= 0 || body.Amount > 1e15 {
			w.WriteHeader(400)
			return
		}
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			_, _ = io.WriteString(w, `{"transaction_id":"tx-idem"}`)
			return
		}
		n := tx.Add(1)
		_, _ = io.WriteString(w, `{"transaction_id":"tx-`+string(rune('a'+n))+`"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeLogicSpec(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(cliLogicSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInprocFuzzLogic(t *testing.T) {
	scanCLIHome(t)
	var hits atomic.Int64
	srv := cliLogicServer(t, &hits)
	spec := writeLogicSpec(t)

	// dry-run: the sequence is printed, nothing is sent.
	res := runCLIInProcess(t, "fuzz-logic", "--spec", spec, "--target", srv.URL, "--allow-private", "--dry-run")
	if res.code != 0 {
		t.Fatalf("dry-run exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "dry-run") || !strings.Contains(res.stderr, "transfer") {
		t.Fatalf("dry-run output:\nstdout: %s\nstderr: %s", res.stdout, res.stderr)
	}
	if hits.Load() != 0 {
		t.Fatalf("dry-run sent %d requests", hits.Load())
	}

	// live run against a server that validates everything: no findings.
	res = runCLIInProcess(t, "fuzz-logic", "--spec", spec, "--target", srv.URL, "--allow-private")
	if res.code != 0 {
		t.Fatalf("live exit %d\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "findings:  0") {
		t.Fatalf("false positive against a secure target:\n%s", res.stdout)
	}
	if hits.Load() == 0 {
		t.Fatal("the live run sent nothing")
	}

	// JSON output is the standard finding record shape.
	out := filepath.Join(t.TempDir(), "logic.json")
	res = runCLIInProcess(t, "fuzz-logic", "--spec", spec, "--target", srv.URL, "--allow-private", "--output-json", out)
	if res.code != 0 {
		t.Fatalf("json exit %d\nstderr: %s", res.code, res.stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Findings []map[string]any `json:"findings"`
		Requests int              `json:"requests"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("json output: %v\n%s", err, raw)
	}
	if result.Requests == 0 {
		t.Fatalf("json output has no requests: %s", raw)
	}
}

func TestInprocFuzzLogicGate(t *testing.T) {
	scanCLIHome(t)
	spec := writeLogicSpec(t)
	// RFC1918/loopback private targets are local-free for DX. The command must
	// not be blocked by authorization policy.
	res := runCLIInProcess(t, "fuzz-logic", "--spec", spec, "--target", "http://127.0.0.1:1/")
	if res.code == authzDeniedExitCode {
		t.Fatalf("private target was denied by authz, want local-free allowance (stderr: %s)", res.stderr)
	}
	if !strings.Contains(res.stderr, "authorization: ok") {
		t.Errorf("stderr = %q, want authorization ok", res.stderr)
	}
	if strings.Contains(res.stderr, "BLOCKED by authorization policy") {
		t.Errorf("stderr = %q, should not be blocked by authorization policy", res.stderr)
	}

	// Missing --spec is a usage error.
	if res := runCLIInProcess(t, "fuzz-logic", "--target", "https://bank.example"); res.code == 0 {
		t.Fatal("missing --spec accepted")
	}
	// A spec that is not a spec is rejected.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("hello: world"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCLIInProcess(t, "fuzz-logic", "--spec", bad, "--target", "https://bank.example", "--allow-private"); res.code == 0 {
		t.Fatal("invalid spec accepted")
	}
}
