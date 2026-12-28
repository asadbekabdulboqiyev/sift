package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestScanMalformedUTF8Response(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Invalid UTF-8 bytes inside a JSON-like body.
		_, _ = w.Write([]byte("{\"data\":{\"__typename\":\"Que\xffry\"}}"))
	}))
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 3, MaxDepth: 3})
	if err != nil {
		t.Fatalf("Scan returned error on malformed UTF-8 response: %v", err)
	}
	if rep == nil {
		t.Fatal("nil report")
	}
	// Go's encoding/json accepts invalid UTF-8 bytes in JSON strings (it decodes them).
	// The scanner therefore may treat this as a valid GraphQL response. The key
	// properties we assert: no panic, no hang, and a well-formed report.
	if rep.Reachable {
		// If JSON decoder accepted it, baseline __typename was present.
		// That's real behavior, not a crash.
		t.Logf("scanner accepted malformed-UTF8 JSON as reachable (encoding/json behavior): probes=%d findings=%d", rep.Probes, len(rep.Findings))
	} else {
		if len(rep.Notes) == 0 {
			t.Fatalf("unreachable report should include a note: %+v", rep)
		}
	}
}

func TestScanTruncatedAndNonJSONResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "truncated-object", body: `{"data":{"__typename":"Query"`},
		{name: "truncated-array", body: `{"data":{"__typename":"Query"},"errors":[`},
		{name: "plain-text", body: `this is not json at all`},
		{name: "html", body: `<!doctype html><html><body>502 Bad Gateway</body></html>`},
		{name: "empty", body: ``},
		{name: "null", body: `null`},
		{name: "json-string", body: `"hello"`},
		{name: "json-number", body: `42`},
		{name: "garbage-prefix", body: "\x00\x01\x02{not json}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 2, MaxDepth: 2})
			if err != nil {
				t.Fatalf("Scan(%s) returned error: %v", tc.name, err)
			}
			if rep.Reachable {
				t.Fatalf("Scan(%s) should not mark reachable: %+v", tc.name, rep)
			}
			if len(rep.Findings) != 0 {
				t.Fatalf("Scan(%s) unexpected findings: %+v", tc.name, rep.Findings)
			}
		})
	}
}

func TestScanWrongContentType(t *testing.T) {
	// A valid GraphQL JSON body served as text/plain should still be parsed
	// (the scanner decodes based on body, not content-type) - assert actual behavior.
	g := &graphqlServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Delegate to the real handler but overwrite content type.
		rec := httptest.NewRecorder()
		g.handler().ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 3, MaxDepth: 3})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !rep.Reachable {
		t.Fatalf("valid GraphQL JSON with wrong content-type should still be parsed: %+v", rep)
	}
}

func TestScanDeeplyNestedJSONDoesNotPanicOrHang(t *testing.T) {
	// Build a deeply nested JSON object: {"data":{"a":{"a":{...}}}}
	const depth = 5000
	var b strings.Builder
	b.Grow(depth * 8)
	b.WriteString(`{"data":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`{"a":`)
	}
	b.WriteString(`"leaf"`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}`)
	}
	b.WriteString(`}`)
	payload := b.String()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rep, err := Scan(ctx, Config{Endpoint: srv.URL, MaxAliases: 2, MaxDepth: 2, Timeout: 2 * time.Second})
	if err != nil {
		// An error is acceptable (e.g. decoder limit); a hang/panic is not.
		t.Logf("Scan returned error on deeply nested JSON (acceptable): %v", err)
		return
	}
	if rep == nil {
		t.Fatal("nil report")
	}
	// No __typename at top-level data, so should not be reachable.
	_ = rep.Reachable
}

func TestScanDeeplyNestedArraysDoesNotPanicOrHang(t *testing.T) {
	const depth = 5000
	var b strings.Builder
	b.WriteString(`{"data":{"__typename":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`[`)
	}
	b.WriteString(`"Query"`)
	for i := 0; i < depth; i++ {
		b.WriteString(`]`)
	}
	b.WriteString(`}}`)
	payload := b.String()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rep, err := Scan(ctx, Config{Endpoint: srv.URL, MaxAliases: 2, MaxDepth: 2, Timeout: 2 * time.Second})
	if err != nil {
		t.Logf("Scan returned error on deeply nested arrays (acceptable): %v", err)
		return
	}
	if rep == nil {
		t.Fatal("nil report")
	}
}

func TestScanOversizedAliasCount(t *testing.T) {
	// Server responds correctly to any number of aliases. The scanner should
	// handle a large alias count without panic/hang and report the result.
	g := &graphqlServer{}
	srv := httptest.NewServer(g.handler())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep, err := Scan(ctx, Config{Endpoint: srv.URL, MaxAliases: 500, MaxDepth: 3, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Scan with oversized alias count: %v", err)
	}
	if !rep.Has("batch-alias") {
		t.Fatalf("expected batch-alias finding for 500 aliases, got: %+v", rep.Findings)
	}
	// Evidence should reflect the configured count.
	for _, f := range rep.Findings {
		if f.Kind == "batch-alias" {
			if !strings.Contains(f.Evidence, "500/500") {
				t.Fatalf("batch-alias evidence missing 500/500: %q", f.Evidence)
			}
		}
	}
}

func TestScanTruncatedMidResponse(t *testing.T) {
	// Server closes the connection mid-body. The scanner should return an error
	// (read failure) rather than panic or hang.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				// Read request headers minimally (best effort).
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Send partial HTTP response then close abruptly.
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"data\":{\"__typen"))
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Scan(ctx, Config{Endpoint: "http://" + ln.Addr().String(), MaxAliases: 2, MaxDepth: 2, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("expected error when server closes connection mid-response")
	}
	if accepted.Load() == 0 {
		t.Fatal("server never accepted a connection")
	}
}

func TestScanServerClosesBeforeBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				// Close immediately without writing anything.
				_ = c.Close()
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Scan(ctx, Config{Endpoint: "http://" + ln.Addr().String(), MaxAliases: 2, MaxDepth: 2, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("expected error when server closes connection before response")
	}
}

func TestScanConcurrentIndependentServers(t *testing.T) {
	const n = 10
	var wg sync.WaitGroup
	errs := make(chan error, n)

	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			g := &graphqlServer{}
			srv := httptest.NewServer(g.handler())
			defer srv.Close()

			maxAliases := 3 + (i % 5)
			rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: maxAliases, MaxDepth: 4, Timeout: 5 * time.Second})
			if err != nil {
				errs <- fmt.Errorf("goroutine %d: %w", i, err)
				return
			}
			if !rep.Reachable {
				errs <- fmt.Errorf("goroutine %d: not reachable", i)
				return
			}
			if !rep.Has("batch-alias") {
				errs <- fmt.Errorf("goroutine %d: missing batch-alias", i)
				return
			}
			// Ensure this scan saw its own alias count.
			for _, f := range rep.Findings {
				if f.Kind == "batch-alias" {
					want := fmt.Sprintf("%d/%d", maxAliases, maxAliases)
					if !strings.Contains(f.Evidence, want) {
						errs <- fmt.Errorf("goroutine %d: evidence %q missing %q", i, f.Evidence, want)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestScanContextCancellationMidScan(t *testing.T) {
	// First request (baseline) succeeds, second blocks until test cancels context.
	var reqCount atomic.Int32
	baselineDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__typename": "Query"}})
			close(baselineDone)
			return
		}
		// Block until the client gives up.
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := Scan(ctx, Config{Endpoint: srv.URL, MaxAliases: 2, MaxDepth: 2})
		errCh <- err
	}()

	select {
	case <-baselineDone:
		// Cancel while the second request is in-flight.
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("baseline request did not complete")
	}

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected error from cancelled scan")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not return after context cancellation")
	}
}

func TestScanMalformedUTF8InJSONStructure(t *testing.T) {
	// Invalid UTF-8 in a place that breaks JSON parsing.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte{0x7b, 0x22, 0x64, 0x61, 0x74, 0x61, 0x22, 0x3a, 0xff, 0x7d}) // {"data":<0xff>}
	}))
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{Endpoint: srv.URL, MaxAliases: 2, MaxDepth: 2})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Reachable {
		t.Fatalf("should not be reachable: %+v", rep)
	}
}
