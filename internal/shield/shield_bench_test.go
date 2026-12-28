package shield

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// bankResponse is a realistic, benign banking JSON body: no cardholder data,
// no national ids. It is what the hot path must pass through untouched.
const bankResponse = `{"account":{"id":"acct_001","currency":"UZS","balance":"1250000.50"},` +
	`"transactions":[{"id":"txn_1","amount":"100.00","status":"posted"},` +
	`{"id":"txn_2","amount":"250.00","status":"posted"}],"request_id":"r-1"}`

// BenchmarkShieldHotPath measures one full inline request/response cycle
// through the gateway (detection + proxy + response DLP) against a local
// upstream. It is the throughput proof for the zero-copy inspection work.
func BenchmarkShieldHotPath(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, bankResponse)
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		b.Fatal(err)
	}
	g, err := New(Config{Upstream: u, BanCapacity: 8, MaxForensicEvents: 8})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = g.Close() }()
	body := `{"amount":"100.00","currency":"UZS"}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/accounts/123/statement", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	}
}
