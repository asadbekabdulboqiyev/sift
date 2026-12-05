package urlcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheck_LocalHTTPServer_Matrix(t *testing.T) {
	t.Run("code_200", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_201", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_204", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_301", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(301); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_302", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(302); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_400", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_401", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_403", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_404", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_500", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_502", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("code_503", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503); _, _ = w.Write([]byte("hello")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_0", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("login")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_1", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("sign in")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_2", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("verify your account"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_3", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("password reset"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_4", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("update payment"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_5", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("wallet unlock"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_6", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("normal page"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("body_7", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("welcome")) }))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("hdr_0", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("hdr_1", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "PHP/5.6.40")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("hdr_2", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "Apache/2.4.49")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
	t.Run("hdr_3", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-AspNet-Version", "4.0.30319")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL)
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.NormalizedURL == "" {
			t.Fatal("empty normalized url")
		}
		if res.Host == "" {
			t.Fatal("empty host")
		}
		if len(res.Checks) == 0 {
			t.Fatal("expected checks")
		}
		if res.Verdict == "SAFE" && res.RiskScore == 0 {
			t.Fatalf("expected risk signals for local http target, got %+v", res)
		}
	})
}

func TestCheck_IPHost_LocalServer_Matrix(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); _, _ = w.Write([]byte("ok")) }))
	defer ts.Close()
	t.Run("ip_0", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/?case=0&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_1", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/login?case=1&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_2", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/signin?case=2&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_3", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/verify-account?case=3&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_4", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/reset-password?case=4&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_5", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/update-payment?case=5&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_6", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/wallet?case=6&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_7", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/secure/update?case=7&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_8", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/account?case=8&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_9", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/auth?case=9&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_10", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/confirm?case=10&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_11", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/password?case=11&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_12", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/banking?case=12&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_13", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/gift?case=13&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_14", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/bonus?case=14&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_15", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/claim?case=15&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_16", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/unlock?case=16&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_17", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/support?case=17&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_18", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/invoice?case=18&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_19", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/pay?case=19&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_20", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/?case=20&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_21", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/login?case=21&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_22", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/signin?case=22&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_23", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/verify-account?case=23&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_24", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/reset-password?case=24&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_25", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/update-payment?case=25&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_26", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/wallet?case=26&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_27", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/secure/update?case=27&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_28", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/account?case=28&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_29", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/auth?case=29&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_30", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/confirm?case=30&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_31", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/password?case=31&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_32", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/banking?case=32&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_33", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/gift?case=33&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_34", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/bonus?case=34&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_35", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/claim?case=35&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_36", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/unlock?case=36&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_37", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/support?case=37&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_38", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/invoice?case=38&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_39", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/pay?case=39&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_40", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/?case=40&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_41", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/login?case=41&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_42", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/signin?case=42&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_43", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/verify-account?case=43&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_44", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/reset-password?case=44&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_45", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/update-payment?case=45&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_46", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/wallet?case=46&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_47", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/secure/update?case=47&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_48", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/account?case=48&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_49", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/auth?case=49&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_50", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/confirm?case=50&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_51", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/password?case=51&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_52", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/banking?case=52&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_53", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/gift?case=53&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_54", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/bonus?case=54&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_55", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/claim?case=55&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_56", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/unlock?case=56&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_57", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/support?case=57&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_58", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/invoice?case=58&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_59", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/pay?case=59&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_60", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/?case=60&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_61", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/login?case=61&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_62", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/signin?case=62&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_63", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/verify-account?case=63&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_64", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/reset-password?case=64&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_65", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/update-payment?case=65&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_66", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/wallet?case=66&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_67", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/secure/update?case=67&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_68", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/account?case=68&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_69", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/auth?case=69&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_70", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/confirm?case=70&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_71", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/password?case=71&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_72", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/banking?case=72&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_73", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/gift?case=73&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_74", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/bonus?case=74&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_75", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/claim?case=75&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_76", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/unlock?case=76&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_77", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/support?case=77&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_78", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/invoice?case=78&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_79", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/pay?case=79&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_80", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/?case=80&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_81", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/login?case=81&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_82", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/signin?case=82&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_83", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/verify-account?case=83&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_84", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/reset-password?case=84&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_85", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/update-payment?case=85&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_86", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/wallet?case=86&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_87", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/secure/update?case=87&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_88", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/account?case=88&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_89", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/auth?case=89&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_90", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/confirm?case=90&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_91", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/password?case=91&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_92", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/banking?case=92&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_93", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/gift?case=93&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_94", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/bonus?case=94&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_95", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/claim?case=95&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_96", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/unlock?case=96&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_97", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/support?case=97&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_98", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/invoice?case=98&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
	t.Run("ip_99", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res := Check(ctx, ts.URL+"/pay?case=99&v=test")
		if res.Verdict != "RISKY" {
			t.Fatalf("expected RISKY for IP host, got verdict=%s score=%d host=%s", res.Verdict, res.RiskScore, res.Host)
		}
		if res.RiskScore < 20 {
			t.Fatalf("risk score too low: %d", res.RiskScore)
		}
		found := false
		for _, c := range res.Checks {
			if c.Name == "Host type" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing Host type check: %+v", res.Checks)
		}
	})
}

func TestCheck_InvalidInputs_Matrix(t *testing.T) {
	t.Run("bad_0", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_1", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "   ")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_2", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "\n\t")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_3", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "ftp://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_4", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "javascript:alert(1)")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_5", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "data:text/html,hi")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_6", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "file:///etc/passwd")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_7", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http://")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_8", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "https://")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_9", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "//missing-scheme")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_10", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http:/bad")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_11", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http:bad")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_12", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "https:bad")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_13", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "mailto:test@example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_14", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "ssh://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_15", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "ws://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_16", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "wss://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_17", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "not a url at all")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_18", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "::::")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_19", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http://[::1")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_20", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "gopher://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_21", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "ldap://example.com")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_22", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "ftp://127.0.0.1")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_23", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "file://127.0.0.1/etc/passwd")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_24", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "telnet://127.0.0.1")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_25", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "dict://127.0.0.1")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_26", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http://%zz")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_27", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "https://%zz")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_28", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "javascript://x")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_29", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "vbscript:alert(1)")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_30", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "blob:http://127.0.0.1/abc")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_31", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "about:blank")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_32", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "chrome://settings")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_33", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "edge://settings")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_34", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "view-source:http://127.0.0.1")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_35", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http:///nohost")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_36", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "https:///nohost")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_37", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "http://:80")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
	t.Run("bad_38", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		res := Check(ctx, "https://:443")
		if res.Verdict == "" {
			t.Fatal("empty verdict")
		}
		if res.RiskLevel == "" {
			t.Fatal("empty risk level")
		}
	})
}
