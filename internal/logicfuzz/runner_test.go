package logicfuzz

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// seqSpec is a four-step bank API: login -> register -> card -> transfer.
const seqSpec = `
openapi: 3.0.3
info: {title: Seq, version: "1"}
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
            schema: {type: object, properties: {username: {type: string}, password: {type: string}}}
      responses:
        "201":
          description: created
          content:
            application/json:
              schema: {type: object, properties: {id: {type: string}, account_id: {type: string}}}
  /accounts/{accountId}/cards:
    post:
      operationId: createCard
      parameters:
        - {name: accountId, in: path, required: true, schema: {type: string}}
      responses:
        "201":
          description: created
          content:
            application/json:
              schema: {type: object, properties: {card_id: {type: string}}}
  /accounts/{accountId}/transfer:
    post:
      operationId: transfer
      parameters:
        - {name: accountId, in: path, required: true, schema: {type: string}}
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {account_id: {type: string}, currency: {type: string}, amount: {type: number}}}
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

func seqSteps(t *testing.T) []Step {
	t.Helper()
	spec, err := ParseSpec([]byte(seqSpec))
	if err != nil {
		t.Fatal(err)
	}
	return BuildSequence(spec)
}

// secureBank is a correct implementation: auth required, amounts validated,
// idempotency honoured, the session's account enforced.
func secureBank(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	tx := 0
	idem := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"tok-1"}`)
	})
	mux.HandleFunc("/users/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":"u1","account_id":"acc-1"}`)
	})
	mux.HandleFunc("/accounts/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/cards"):
			if !strings.Contains(r.URL.Path, "acc-1") {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"card_id":"card-1"}`)
		case strings.HasSuffix(r.URL.Path, "/transfer"):
			var body struct {
				AccountID string  `json:"account_id"`
				Amount    float64 `json:"amount"`
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			if body.AccountID != "acc-1" {
				w.WriteHeader(403)
				_, _ = io.WriteString(w, `{"error":"foreign account"}`)
				return
			}
			if body.Amount <= 0 || body.Amount > 1e15 {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"invalid amount"}`)
				return
			}
			key := r.Header.Get("Idempotency-Key")
			if key != "" {
				if stored, ok := idem[key]; ok {
					_, _ = io.WriteString(w, `{"transaction_id":"`+stored+`"}`)
					return
				}
			}
			mu.Lock()
			tx++
			id := "tx-" + string(rune('a'+tx))
			if key != "" {
				idem[key] = id
			}
			mu.Unlock()
			_, _ = io.WriteString(w, `{"transaction_id":"`+id+`"}`)
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestRunSequenceAgainstASecureServer(t *testing.T) {
	srv, paths := secureBank(t)
	res := RunSequence(RunnerConfig{
		BaseURL: srv.URL, Steps: seqSteps(t), Doer: srv.Client(),
	})
	if len(res.Findings) != 0 {
		for _, f := range res.Findings {
			t.Errorf("false positive on a secure server: [%s] %s: %s", f.Severity, f.Title, f.Evidence)
		}
	}
	if res.Executed != 4 {
		t.Fatalf("executed %d of %d steps: %+v", res.Executed, res.Steps, res.Skipped)
	}
	// The card step ran after register and bound the captured account id.
	joined := strings.Join(*paths, "\n")
	card := strings.Index(joined, "POST /accounts/acc-1/cards")
	transfer := strings.Index(joined, "POST /accounts/acc-1/transfer")
	if card < 0 || transfer < 0 || card > transfer {
		t.Fatalf("steps ran out of order or without the captured id:\n%s", joined)
	}
}

// vulnerableBank accepts everything the mutators try.
func vulnerableBank(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	tx := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"tok-1"}`)
	})
	mux.HandleFunc("/users/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":"u1","account_id":"acc-1"}`)
	})
	mux.HandleFunc("/accounts/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cards") {
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"card_id":"card-1"}`)
			return
		}
		// No auth check, no amount validation, no idempotency and the body is
		// echoed back: every flaw the runner knows how to detect.
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		tx++
		id := "tx-" + string(rune('a'+tx%26))
		mu.Unlock()
		body["transaction_id"] = id
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRunSequenceFindsTheFlaws(t *testing.T) {
	srv := vulnerableBank(t)
	res := RunSequence(RunnerConfig{
		BaseURL: srv.URL, Steps: seqSteps(t), Doer: srv.Client(), Replay: 4,
	})
	want := []string{
		"Financial action accepted without authentication",
		"Boundary amount -100.00 accepted",
		"Idempotency key not enforced",
		"Cross-account identity accepted",
	}
	titles := make([]string, len(res.Findings))
	for i, f := range res.Findings {
		titles[i] = f.Title
		if f.ID == "" || f.Source != "logicfuzz" || f.CWE == "" || f.Remediation == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
	for _, w := range want {
		found := false
		for _, title := range titles {
			if strings.Contains(title, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing finding %q; got %v", w, titles)
		}
	}
	if res.Requests > 240 {
		t.Fatalf("request budget exceeded: %d", res.Requests)
	}
}

func TestRunSequenceRespectsTheBudget(t *testing.T) {
	srv, _ := secureBank(t)
	res := RunSequence(RunnerConfig{
		BaseURL: srv.URL, Steps: seqSteps(t), Doer: srv.Client(), MaxRequests: 3,
	})
	if res.Requests > 3 {
		t.Fatalf("sent %d requests with a budget of 3", res.Requests)
	}
	if res.Executed >= res.Steps {
		t.Fatalf("the budget did not cut the sequence short: %+v", res)
	}
	if len(res.Skipped) == 0 {
		t.Fatal("no skip was recorded")
	}
}

func TestRunSequenceIsDeterministic(t *testing.T) {
	run := func() []string {
		srv, paths := secureBank(t)
		RunSequence(RunnerConfig{BaseURL: srv.URL, Steps: seqSteps(t), Doer: srv.Client()})
		return append([]string(nil), *paths...)
	}
	a, b := run(), run()
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("two runs differ:\n%v\n%v", a, b)
	}
}

func TestRunSequenceHandlesAnUnreachableTarget(t *testing.T) {
	steps := seqSteps(t)
	res := RunSequence(RunnerConfig{BaseURL: "http://127.0.0.1:1", Steps: steps, Doer: &http.Client{}})
	if res.Executed != 0 || len(res.Skipped) == 0 {
		t.Fatalf("result = %+v", res)
	}
}
