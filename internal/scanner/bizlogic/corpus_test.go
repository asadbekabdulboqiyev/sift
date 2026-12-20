package bizlogic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func probeNames(rep *Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.Probe)
	}
	sort.Strings(out)
	return out
}

func namesEqual(a, b []string) bool {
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

// TestCorpusAmountBenignAndMalicious: a 2xx rejection that echoes the amount is
// never an accepted mutation; an explicit acceptance or a receipted amount is.
func TestCorpusAmountBenignAndMalicious(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		h    func(w http.ResponseWriter, body string)
		want []string
	}{
		{"success-marker-negative", func(w http.ResponseWriter, body string) {
			if strings.Contains(body, "-100.00") {
				fmt.Fprint(w, `{"success":true}`)
				return
			}
			http.Error(w, "rejected", http.StatusBadRequest)
		}, []string{"amount-negative-amount"}},
		{"reject-400", func(w http.ResponseWriter, _ string) {
			http.Error(w, "rejected", http.StatusBadRequest)
		}, nil},
		{"error-200-with-echo", func(w http.ResponseWriter, body string) {
			fmt.Fprintf(w, `{"error":"invalid amount","amount":%q}`, extractAmount(body))
		}, nil},
		{"message-200-with-echo", func(w http.ResponseWriter, _ string) {
			fmt.Fprint(w, `{"message":"amount must be positive","amount":"-100.00"}`)
		}, nil},
		{"echo-with-txn", func(w http.ResponseWriter, body string) {
			if !strings.Contains(body, "-100.00") {
				http.Error(w, "rejected", http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"txn":"T-1","amount":%q}`, extractAmount(body))
		}, []string{"amount-negative-amount"}},
		{"echo-only", func(w http.ResponseWriter, body string) {
			if !strings.Contains(body, "-100.00") {
				http.Error(w, "rejected", http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"amount":%q}`, extractAmount(body))
		}, nil},
		{"success-false", func(w http.ResponseWriter, _ string) {
			fmt.Fprint(w, `{"success":false,"amount":"-100.00"}`)
		}, nil},
		{"status-rejected", func(w http.ResponseWriter, _ string) {
			fmt.Fprint(w, `{"status":"rejected","amount":"-100.00"}`)
		}, nil},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				tc.h(w, string(body))
			}))
			defer srv.Close()
			rep, err := RunAmountProbes(context.Background(), Config{Timeout: 2 * time.Second}, Endpoint{
				Name: "transfer", Method: http.MethodPost, URL: srv.URL,
				BodyTemplate: `{"amount":"{{amount}}","currency":"{{currency}}"}`,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := probeNames(rep); !namesEqual(got, tc.want) {
				t.Fatalf("findings = %v, want %v (%+v)", got, tc.want, rep.Findings)
			}
		})
	}
}

// extractAmount pulls the amount out of the template-rendered body.
func extractAmount(body string) string {
	var req struct {
		Amount string `json:"amount"`
	}
	_ = json.Unmarshal([]byte(body), &req)
	return req.Amount
}

// flowServer serves /otp (sets a verified cookie) and /commit (needs the
// cookie, never consumes it) and delegates the commit answer to answer.
func flowServer(t *testing.T, answer func(n int, w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	n := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/otp", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "verified", Value: "1", Path: "/"})
		fmt.Fprint(w, `{"verified":true}`)
	})
	mux.HandleFunc("/commit", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("verified")
		if err != nil || c.Value != "1" {
			http.Error(w, "otp required", http.StatusForbidden)
			return
		}
		n++
		answer(n, w)
	})
	return httptest.NewServer(mux)
}

func flowFor(srv *httptest.Server) *Flow {
	return &Flow{Name: "pay", Steps: []FlowStep{
		{Name: "otp_verify", Method: http.MethodPost, URL: srv.URL + "/otp"},
		{Name: "commit", Method: http.MethodPost, URL: srv.URL + "/commit"},
	}}
}

// TestCorpusFlowBenignAndMalicious: only a replay with a meaningful body change
// (or a real state delta) is a finding; volatile-only differences are not.
func TestCorpusFlowBenignAndMalicious(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		h    func(n int, w http.ResponseWriter)
		want []string
	}{
		{"guarded", func(n int, w http.ResponseWriter) {
			if n > 1 {
				http.Error(w, "already used", http.StatusConflict)
				return
			}
			fmt.Fprintf(w, `{"txn":"T%d"}`, n)
		}, nil},
		{"replay-volatile-only", func(n int, w http.ResponseWriter) {
			fmt.Fprintf(w, `{"txn":"T1","ts":%d}`, time.Now().UnixNano()+int64(n))
		}, nil},
		{"replay-balance-delta", func(n int, w http.ResponseWriter) {
			fmt.Fprintf(w, `{"txn":"T%d","balance":%d}`, n, 100-10*n)
		}, []string{"workflow-state-replay"}},
		{"replay-rejection", func(n int, w http.ResponseWriter) {
			if n > 1 {
				fmt.Fprint(w, `{"error":"duplicate replay"}`)
				return
			}
			fmt.Fprint(w, `{"txn":"T1"}`)
		}, nil},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := flowServer(t, tc.h)
			defer srv.Close()
			jar, _ := cookiejar.New(nil)
			client := srv.Client()
			client.Jar = jar
			rep, err := RunFlowProbes(context.Background(), Config{Client: client, Timeout: 2 * time.Second}, flowFor(srv))
			if err != nil {
				t.Fatal(err)
			}
			if got := probeNames(rep); !namesEqual(got, tc.want) {
				t.Fatalf("findings = %v, want %v (%+v)", got, tc.want, rep.Findings)
			}
			if tc.name == "replay-balance-delta" && len(rep.Findings) == 1 && !strings.Contains(rep.Findings[0].Evidence, "state changed") {
				t.Fatalf("balance delta not named in evidence: %q", rep.Findings[0].Evidence)
			}
		})
	}
}

// TestCorpusFlowStepSkip requires the skipped step to look successful, not to
// return a 2xx error envelope.
func TestCorpusFlowStepSkip(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/commit") {
			fmt.Fprint(w, `{"error":"otp required","success":false}`)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	flow := &Flow{Name: "pay", Steps: []FlowStep{
		{Name: "otp_verify", Method: http.MethodPost, URL: srv.URL + "/otp"},
		{Name: "commit", Method: http.MethodPost, URL: srv.URL + "/commit"},
	}}
	rep, err := RunFlowProbes(context.Background(), Config{Timeout: 2 * time.Second}, flow)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.Probe == "workflow-step-skip" {
			t.Fatalf("2xx error envelope treated as a successful skipped step: %+v", f)
		}
	}
}

// TestCorpusOTPBenignAndMalicious covers the OTP evasion family.
func TestCorpusOTPBenignAndMalicious(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		tpl    string
		h      func(w http.ResponseWriter, r *http.Request, body string)
		want   []string
		absent []string
	}{
		{
			name: "hardened", tpl: `{"otp":"{{otp}}"}`,
			h: func(w http.ResponseWriter, r *http.Request, body string) {
				http.Error(w, "invalid otp", http.StatusUnauthorized)
			},
		},
		{
			name: "broken", tpl: `{"otp":"{{otp}}"}`,
			h: func(w http.ResponseWriter, r *http.Request, body string) {
				fmt.Fprint(w, `{"success":true}`)
			},
			want: []string{"otp-not-validated"},
		},
		{
			name: "spoofable", tpl: `{"otp":"{{otp}}"}`,
			h: func(w http.ResponseWriter, r *http.Request, body string) {
				if r.Header.Get("X-Forwarded-For") != "" || strings.Contains(body, `"Otp"`) {
					fmt.Fprint(w, `{"success":true}`)
					return
				}
				http.Error(w, "invalid otp", http.StatusUnauthorized)
			},
			want: []string{"otp-header-spoof", "otp-parameter-pollution"},
		},
		{
			name: "baseline-200-rejection", tpl: `{"otp":"{{otp}}"}`,
			h: func(w http.ResponseWriter, r *http.Request, body string) {
				if r.Header.Get("X-Forwarded-For") != "" {
					fmt.Fprint(w, `{"success":true}`)
					return
				}
				fmt.Fprint(w, `{"success":false,"message":"invalid otp"}`)
			},
			want: []string{"otp-header-spoof"},
		},
		{
			name: "form-encoded-no-pollution", tpl: `otp={{otp}}&x=1`,
			h: func(w http.ResponseWriter, r *http.Request, body string) {
				if r.Header.Get("X-Forwarded-For") != "" {
					fmt.Fprint(w, `{"success":true}`)
					return
				}
				http.Error(w, "invalid otp", http.StatusUnauthorized)
			},
			want:   []string{"otp-header-spoof"},
			absent: []string{"otp-parameter-pollution"},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				tc.h(w, r, string(body))
			}))
			defer srv.Close()
			rep, err := RunOTPProbes(context.Background(), Config{}, Endpoint{Name: "otp", Method: http.MethodPost, URL: srv.URL, BodyTemplate: tc.tpl})
			if err != nil {
				t.Fatal(err)
			}
			got := probeNames(rep)
			for _, k := range tc.want {
				found := false
				for _, g := range got {
					if g == k {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing %q: %v (%+v)", k, got, rep.Findings)
				}
			}
			for _, k := range tc.absent {
				for _, g := range got {
					if g == k {
						t.Fatalf("unexpected %q: %+v", k, rep.Findings)
					}
				}
			}
		})
	}
}
