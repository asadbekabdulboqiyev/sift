package guardproxy

// The benchmarks quantify what the loopback guard hop costs versus a direct
// transport on the same upstream. They exist to keep the safety architecture's
// price measured rather than assumed.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
)

func benchClient(b *testing.B, withProxy bool) {
	b.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	tr := &http.Transport{MaxIdleConnsPerHost: 64}
	var closer io.Closer
	if withProxy {
		lazy := NewLazy(Options{
			Control:  func(network, address string, c syscall.RawConn) error { return nil },
			MaxConns: 512,
		})
		tr.Proxy = lazy.ProxySelector()
		closer = lazy
		defer func() { _ = closer.Close() }()
	}
	client := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Get(upstream.URL)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func BenchmarkGuardProxyHop(b *testing.B) { benchClient(b, true) }
func BenchmarkDirectHop(b *testing.B)     { benchClient(b, false) }
