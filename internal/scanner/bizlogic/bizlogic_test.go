package bizlogic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRunAmountProbesVulnerable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"success":true,"accepted":%q}`, string(body))
	}))
	defer srv.Close()

	rep, err := RunAmountProbes(context.Background(), Config{Timeout: 2 * time.Second}, Endpoint{
		Name: "transfer", Method: http.MethodPost, URL: srv.URL,
		BodyTemplate: `{"amount":"{{amount}}","currency":"{{currency}}"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Probes != 4 || len(rep.Findings) != 4 {
		t.Fatalf("probes=%d findings=%v", rep.Probes, rep.Findings)
	}
	for i := 1; i < len(rep.Findings); i++ {
		if rep.Findings[i-1].Probe > rep.Findings[i].Probe {
			t.Fatalf("findings are not sorted: %v", rep.Findings)
		}
	}
}

func TestRunAmountProbesHardened(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Amount   string `json:"amount"`
			Currency string `json:"currency"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		parts := strings.SplitN(req.Amount, ".", 2)
		decimals := 0
		if len(parts) == 2 {
			decimals = len(parts[1])
		}
		bad := strings.HasPrefix(req.Amount, "-") || decimals > 2 || len(parts[0]) > 8 || req.Currency != "USD"
		if bad {
			http.Error(w, "rejected", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"success":true,"amount":"`+req.Amount+`"}`)
	}))
	defer srv.Close()

	rep, err := RunAmountProbes(context.Background(), Config{}, Endpoint{
		Name: "transfer", Method: http.MethodPost, URL: srv.URL,
		BodyTemplate: `{"amount":"{{amount}}","currency":"{{currency}}"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("hardened server flagged: %v", rep.Findings)
	}
}

func TestRunAmountProbesNeedsPlaceholder(t *testing.T) {
	if _, err := RunAmountProbes(context.Background(), Config{}, Endpoint{URL: "http://x", BodyTemplate: `{"x":1}`}); err == nil {
		t.Fatal("template without {{amount}} accepted")
	}
}

func TestParseFlow(t *testing.T) {
	good := []byte(`
name: payment
steps:
  - name: create
    method: POST
    url: http://bank/create
    body: '{"amount": 100}'
  - name: otp_verify
    method: POST
    url: http://bank/otp
  - name: commit
    method: POST
    url: http://bank/commit
`)
	f, err := ParseFlow(good)
	if err != nil || f.Name != "payment" || len(f.Steps) != 3 {
		t.Fatalf("parse = %+v, %v", f, err)
	}
	for name, bad := range map[string]string{
		"malformed":       "steps: [",
		"no steps":        "name: x\n",
		"duplicate names": "steps:\n  - {name: a, url: http://x}\n  - {name: a, url: http://y}\n",
		"missing url":     "steps:\n  - {name: a}\n",
		"unknown field":   "steps:\n  - {name: a, url: http://x, bogus: 1}\n",
	} {
		if _, err := ParseFlow([]byte(bad)); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}

// flowFixture serves a two-step flow. When guarded, /otp sets a cookie and
// /commit requires it once (then 409); when vulnerable, /commit always
// succeeds with a fresh transaction id.
func flowFixture(t *testing.T, guarded bool) *httptest.Server {
	t.Helper()
	txn := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/otp", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "verified", Value: "1", Path: "/"})
		fmt.Fprint(w, `{"verified":true}`)
	})
	mux.HandleFunc("/commit", func(w http.ResponseWriter, r *http.Request) {
		if guarded {
			c, err := r.Cookie("verified")
			if err != nil || c.Value != "1" {
				http.Error(w, "otp required", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "verified", Value: "used", Path: "/"})
		}
		txn++
		fmt.Fprintf(w, `{"txn":"%d"}`, txn)
	})
	return httptest.NewServer(mux)
}

func TestRunFlowProbesGuarded(t *testing.T) {
	srv := flowFixture(t, true)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := srv.Client()
	client.Jar = jar
	flow := &Flow{Name: "pay", Steps: []FlowStep{
		{Name: "otp_verify", Method: http.MethodPost, URL: srv.URL + "/otp"},
		{Name: "commit", Method: http.MethodPost, URL: srv.URL + "/commit"},
	}}
	rep, err := RunFlowProbes(context.Background(), Config{Client: client, Timeout: 2 * time.Second}, flow)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("guarded flow flagged: %v", rep.Findings)
	}
}

func TestRunFlowProbesVulnerable(t *testing.T) {
	srv := flowFixture(t, false)
	defer srv.Close()
	flow := &Flow{Name: "pay", Steps: []FlowStep{
		{Name: "otp_verify", Method: http.MethodPost, URL: srv.URL + "/otp"},
		{Name: "commit", Method: http.MethodPost, URL: srv.URL + "/commit"},
	}}
	rep, err := RunFlowProbes(context.Background(), Config{Client: srv.Client(), Timeout: 2 * time.Second}, flow)
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]bool{}
	for _, f := range rep.Findings {
		probes[f.Probe] = true
	}
	if !probes["workflow-step-skip"] || !probes["workflow-state-replay"] {
		t.Fatalf("vulnerable flow findings = %v", rep.Findings)
	}
}

func TestRunOTPProbes(t *testing.T) {
	newSrv := func(mode string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			invalid := strings.Contains(string(body), "000000")
			switch mode {
			case "hardened":
				http.Error(w, "invalid otp", http.StatusUnauthorized)
			case "broken":
				fmt.Fprint(w, `{"success":true}`)
			case "spoofable":
				if r.Header.Get("X-Forwarded-For") != "" || strings.Contains(string(body), `"Otp"`) {
					fmt.Fprint(w, `{"success":true}`)
					return
				}
				if invalid {
					http.Error(w, "invalid otp", http.StatusUnauthorized)
					return
				}
				fmt.Fprint(w, `{"success":true}`)
			}
		}))
	}
	ep := func(url string) Endpoint {
		return Endpoint{Name: "otp", Method: http.MethodPost, URL: url, BodyTemplate: `{"otp":"{{otp}}"}`}
	}
	ctx := context.Background()

	srv := newSrv("hardened")
	rep, err := RunOTPProbes(ctx, Config{}, ep(srv.URL))
	srv.Close()
	if err != nil || len(rep.Findings) != 0 {
		t.Fatalf("hardened = %v, %v", rep, err)
	}

	srv = newSrv("broken")
	rep, err = RunOTPProbes(ctx, Config{}, ep(srv.URL))
	srv.Close()
	if err != nil || len(rep.Findings) != 1 || rep.Findings[0].Probe != "otp-not-validated" {
		t.Fatalf("broken = %v, %v", rep, err)
	}

	srv = newSrv("spoofable")
	rep, err = RunOTPProbes(ctx, Config{}, ep(srv.URL))
	srv.Close()
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]bool{}
	for _, f := range rep.Findings {
		probes[f.Probe] = true
	}
	if !probes["otp-header-spoof"] || !probes["otp-parameter-pollution"] {
		t.Fatalf("spoofable findings = %v", rep.Findings)
	}

	if _, err := RunOTPProbes(ctx, Config{}, Endpoint{URL: "http://x", BodyTemplate: `{}`}); err == nil {
		t.Fatal("template without {{otp}} accepted")
	}
}
