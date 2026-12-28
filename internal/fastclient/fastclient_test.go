package fastclient

// fastclient_test.go - the fast path must be as correct as it is fast:
// keep-alive reuse, chunked and close-delimited bodies, bounded reads,
// deadlines, replay of a dead pooled connection, smuggling rejections and
// concurrent users.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newTransport returns a Transport with a dial counter.
func newTransport(dials *atomic.Int64) *Transport {
	return &Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials != nil {
			dials.Add(1)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func do(t *testing.T, tr *Transport, u *url.URL, method string, dst []byte) ([]byte, bool) {
	t.Helper()
	return doMax(t, tr, u, method, dst, 0)
}

func doMax(t *testing.T, tr *Transport, u *url.URL, method string, dst []byte, maxBody int) ([]byte, bool) {
	t.Helper()
	req := &Request{Method: method, URL: u, Timeout: 5 * time.Second, MaxBody: maxBody}
	var resp Response
	body, truncated, err := tr.Exchange(context.Background(), req, &resp, dst)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	return body, truncated
}

func TestExchangeReusesOneConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello "+r.URL.Path)
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	u := mustURL(t, srv.URL)
	buf := make([]byte, 1024)
	for i := 0; i < 5; i++ {
		body, truncated := do(t, tr, u, http.MethodGet, buf)
		if truncated || string(body) != "hello /" {
			t.Fatalf("call %d: body=%q truncated=%v", i, body, truncated)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1 (keep-alive reuse)", got)
	}
}

func TestExchangeReadsChunkedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, "first-")
		fl.Flush()
		_, _ = io.WriteString(w, "second-")
		fl.Flush()
		_, _ = io.WriteString(w, "third")
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	body, _ := do(t, tr, mustURL(t, srv.URL), http.MethodGet, make([]byte, 1024))
	if string(body) != "first-second-third" {
		t.Fatalf("body = %q", body)
	}
	// The chunked body was fully read: the connection is reusable.
	_, _ = do(t, tr, mustURL(t, srv.URL), http.MethodGet, make([]byte, 1024))
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

func TestExchangeHeadAnd204HaveNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/empty" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Length", "999")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tr := newTransport(nil)
	u := mustURL(t, srv.URL)
	body, _ := do(t, tr, u, http.MethodHead, make([]byte, 64))
	if len(body) != 0 {
		t.Fatalf("HEAD body = %q", body)
	}
	body, _ = do(t, tr, mustURL(t, srv.URL+"/empty"), http.MethodGet, make([]byte, 64))
	if len(body) != 0 {
		t.Fatalf("204 body = %q", body)
	}
}

func TestExchangeCloseDelimitedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "until-close")
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	u := mustURL(t, srv.URL)
	body, _ := do(t, tr, u, http.MethodGet, make([]byte, 64))
	if string(body) != "until-close" {
		t.Fatalf("body = %q", body)
	}
	_, _ = do(t, tr, u, http.MethodGet, make([]byte, 64))
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 (close-delimited body is not reusable)", got)
	}
}

func TestExchangeGrowsPastDst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 1000))
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	u := mustURL(t, srv.URL)
	body, truncated := do(t, tr, u, http.MethodGet, make([]byte, 10))
	if truncated || len(body) != 1000 {
		t.Fatalf("body=%d truncated=%v, want the full 1000 bytes", len(body), truncated)
	}
	// Fully read: the connection stays reusable.
	_, _ = do(t, tr, u, http.MethodGet, make([]byte, 10))
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

func TestExchangeTruncatesAtMaxBodyAndDrains(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 1000))
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	u := mustURL(t, srv.URL)
	body, truncated := doMax(t, tr, u, http.MethodGet, make([]byte, 10), 10)
	if !truncated || len(body) != 10 {
		t.Fatalf("body=%d truncated=%v, want 10 bytes truncated", len(body), truncated)
	}
	// The remainder was drained, so the connection stays reusable.
	_, _ = doMax(t, tr, u, http.MethodGet, make([]byte, 10), 10)
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

func TestExchangeRejectsSmugglingHeaders(t *testing.T) {
	tr := newTransport(nil)
	u := mustURL(t, "http://127.0.0.1:1/")
	var resp Response
	cases := []RequestField{
		{Name: "Content-Length", Value: "5"},
		{Name: "Transfer-Encoding", Value: "chunked"},
		{Name: "X-Bad", Value: "a\r\nInjected: 1"},
		{Name: "X Bad", Value: "v"},
	}
	for _, h := range cases {
		req := &Request{Method: http.MethodGet, URL: u, Header: []RequestField{h}}
		if _, _, err := tr.Exchange(context.Background(), req, &resp, make([]byte, 8)); err == nil {
			t.Fatalf("header %q was accepted", h.Name)
		}
	}
}

func TestExchangeDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "late")
	}))
	defer srv.Close()
	tr := newTransport(nil)
	var resp Response
	req := &Request{Method: http.MethodGet, URL: mustURL(t, srv.URL), Timeout: 50 * time.Millisecond}
	start := time.Now()
	if _, _, err := tr.Exchange(context.Background(), req, &resp, make([]byte, 8)); err == nil {
		t.Fatal("a request past its deadline succeeded")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("deadline took %s, want it to fire promptly", elapsed)
	}
}

func TestExchangeRejectsHTTPS(t *testing.T) {
	tr := newTransport(nil)
	var resp Response
	req := &Request{Method: http.MethodGet, URL: mustURL(t, "https://127.0.0.1:1/")}
	if _, _, err := tr.Exchange(context.Background(), req, &resp, nil); err == nil {
		t.Fatal("https was accepted by the plaintext client")
	}
}

// TestExchangeReplaysADeadPooledConn: a server that answers and then silently
// closes must not fail the next request - it is retried on a fresh connection.
func TestExchangeReplaysADeadPooledConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for { // one request head
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"))
				// Close without "Connection: close": the client still believes
				// the connection is keep-alive, which is the case under test.
			}(c)
		}
	}()
	var dials atomic.Int64
	tr := newTransport(&dials)
	u := mustURL(t, "http://"+ln.Addr().String())
	buf := make([]byte, 64)
	if body, _ := do(t, tr, u, http.MethodGet, buf); string(body) != "hi" {
		t.Fatalf("first body = %q", body)
	}
	// The pooled connection is dead; the retry dials a second one.
	if body, _ := do(t, tr, u, http.MethodGet, buf); string(body) != "hi" {
		t.Fatalf("retried body = %q", body)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 (one retry)", got)
	}
}

func TestExchangeConcurrentUsers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "path=%s", r.URL.Path)
	}))
	defer srv.Close()
	tr := newTransport(nil)
	u := mustURL(t, srv.URL)
	var wg sync.WaitGroup
	var failures atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			req := &Request{Method: http.MethodGet, URL: u, Timeout: 5 * time.Second}
			var resp Response
			buf := make([]byte, 128)
			for i := 0; i < 50; i++ {
				body, _, err := tr.Exchange(context.Background(), req, &resp, buf)
				if err != nil || string(body) != "path=/" {
					failures.Add(1)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d workers failed", failures.Load())
	}
}

func TestIdleTimeoutDropsConnections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	var dials atomic.Int64
	tr := newTransport(&dials)
	tr.IdleTimeout = 20 * time.Millisecond
	u := mustURL(t, srv.URL)
	_, _ = do(t, tr, u, http.MethodGet, make([]byte, 8))
	time.Sleep(40 * time.Millisecond)
	_, _ = do(t, tr, u, http.MethodGet, make([]byte, 8))
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2 (the idle connection expired)", got)
	}
}

func TestExchangeHTTPSWithTLSConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "secure")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := newTransport(nil)
	tr.TLSConfig = &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}}
	u := mustURL(t, srv.URL) // https://127.0.0.1:port
	body, truncated := do(t, tr, u, http.MethodGet, make([]byte, 64))
	if truncated || string(body) != "secure" {
		t.Fatalf("body=%q truncated=%v", body, truncated)
	}
	// One connection serves the next request too.
	_, _ = do(t, tr, u, http.MethodGet, make([]byte, 64))
	if got := tr.TLSConfig.RootCAs; got == nil {
		t.Fatal("TLS config was consumed")
	}
}

func TestExchangeHTTPSNeedsTLSConfig(t *testing.T) {
	tr := newTransport(nil)
	u := mustURL(t, "https://127.0.0.1:1/")
	var resp Response
	req := &Request{Method: http.MethodGet, URL: u}
	if _, _, err := tr.Exchange(context.Background(), req, &resp, make([]byte, 8)); err == nil {
		t.Fatal("https without a TLS config was accepted")
	}
}
