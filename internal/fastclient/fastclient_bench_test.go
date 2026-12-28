package fastclient

// fastclient_bench_test.go - the point of the package: one exchange with the
// fast path vs net/http, same server, same work (GET + read the body).

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func benchServer(b *testing.B) *httptest.Server {
	b.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"id":"bench","items":[1,2,3]}`))
	}))
	b.Cleanup(srv.Close)
	return srv
}

func BenchmarkFastclientExchange(b *testing.B) {
	srv := benchServer(b)
	u, _ := url.Parse(srv.URL)
	tr := &Transport{DialContext: (&netDialer{}).DialContext}
	req := &Request{Method: http.MethodGet, URL: u, Timeout: 5 * time.Second}
	var resp Response
	dst := make([]byte, 8<<10)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := tr.Exchange(context.Background(), req, &resp, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNetHTTPExchange(b *testing.B) {
	srv := benchServer(b)
	cl := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 8}, Timeout: 5 * time.Second}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := cl.Get(srv.URL)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// netDialer is the plain dialer used by the benchmark.
type netDialer struct{}

func (*netDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}
