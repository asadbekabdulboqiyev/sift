package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestMalformedUTF8BodyDoesNotPanic(t *testing.T) {
	var gotBody []byte
	var called atomic.Int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotBody = append([]byte(nil), b...)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	gw, _ := newTestGateway(t, up, nil)

	// Invalid UTF-8 bytes, including continuation bytes and truncated sequences.
	body := []byte{0xff, 0xfe, 0xfd, 0x80, 0x81, '{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xc3, 0x28, '"', '}', 0x00}
	req := httptest.NewRequest(http.MethodPost, "/submit", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	// Must not panic.
	gw.ServeHTTP(rec, req)

	// Malformed UTF-8 by itself is not an attack signature; the request is
	// forwarded unchanged (the gateway must not corrupt or drop bytes).
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if called.Load() != 1 {
		t.Fatalf("upstream calls=%d want 1", called.Load())
	}
	if !bytes.Equal(gotBody, body) {
		t.Fatalf("upstream body was mutated: got %v want %v", gotBody, body)
	}

	// The same malformed bytes carrying an actual SQLi payload must still be
	// blocked (inspection must not choke on invalid UTF-8).
	called.Store(0)
	bad := []byte{0xff, 0xfe, ' ', '\'', ' ', 'O', 'R', ' ', '1', '=', '1', ' ', '-', '-', ' '}
	req2 := httptest.NewRequest(http.MethodPost, "/search", bytes.NewReader(bad))
	req2.Header.Set("Content-Type", "application/octet-stream")
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("malformed+SQLi status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if called.Load() != 0 {
		t.Fatalf("upstream called on blocked malformed SQLi: %d", called.Load())
	}
}

func TestDeeplyNestedGraphQLAliasDetectionNoPanicNoHang(t *testing.T) {
	var called atomic.Int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	gw, _ := newTestGateway(t, up, nil)

	// Deeply nested JSON (not a GraphQL envelope) - must not hang/panic.
	depth := 2000
	var b strings.Builder
	b.WriteString(`{"a":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`{"b":`)
	}
	b.WriteString("1")
	for i := 0; i < depth; i++ {
		b.WriteString("}")
	}
	b.WriteString("}")
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(b.String()))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	// Unmarshal of deeply nested JSON may fail or succeed depending on limits,
	// but the gateway must respond (no hang/panic) and must not crash.
	if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Deeply nested GraphQL query field carrying a real alias burst - must be
	// detected without panic. The query itself is a normal flat alias list.
	var q strings.Builder
	q.WriteString("query {")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&q, "a%d: verifyOtp(code:\"%04d\") ", i, i)
	}
	q.WriteString("}")
	payload := map[string]any{"query": q.String(), "meta": map[string]any{"deep": map[string]any{"deeper": map[string]any{"x": strings.Repeat("y", 1024)}}}}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader(raw))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("alias burst status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	// The alias burst must NOT have reached upstream; only the earlier
	// deep-nested request may have been forwarded as benign.
	// Ensure the alias-burst request never hit upstream.
	if called.Load() > 1 {
		t.Fatalf("upstream called too many times: %d", called.Load())
	}
}

func TestVeryLargeBodies(t *testing.T) {
	var called atomic.Int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	})
	gw, _ := newTestGateway(t, up, func(c *Config) { c.MaxBodyBytes = 1024 })

	// Exactly at limit: should be inspected and forwarded (benign body).
	atLimit := bytes.Repeat([]byte("a"), 1024)
	req := httptest.NewRequest(http.MethodPost, "/ok", bytes.NewReader(atLimit))
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("at-limit status=%d body=%s", rec.Code, rec.Body.String())
	}
	if called.Load() != 1 {
		t.Fatalf("at-limit upstream calls=%d", called.Load())
	}

	// One byte over limit: must be rejected, never reach upstream.
	over := bytes.Repeat([]byte("b"), 1025)
	req2 := httptest.NewRequest(http.MethodPost, "/ok", bytes.NewReader(over))
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if called.Load() != 1 {
		t.Fatalf("over-limit reached upstream: calls=%d", called.Load())
	}

	// Very large body (well over limit) - must be rejected without OOM/panic.
	huge := bytes.Repeat([]byte("c"), 2*1024*1024)
	req3 := httptest.NewRequest(http.MethodPost, "/ok", bytes.NewReader(huge))
	rec3 := httptest.NewRecorder()
	gw.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("huge status=%d", rec3.Code)
	}
	if called.Load() != 1 {
		t.Fatalf("huge reached upstream: calls=%d", called.Load())
	}
}

func TestConcurrentRequestsThroughGateway(t *testing.T) {
	var upstreamCalls atomic.Int64
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Up", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	gw, _ := newTestGateway(t, up, nil)

	const workers = 32
	const perWorker = 20
	var wg sync.WaitGroup
	var blocked, okCount, errs atomic.Int64

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				var req *http.Request
				switch (i + j) % 4 {
				case 0:
					req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/safe/%d/%d", i, j), nil)
				case 1:
					req = httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader(`{"name":"ok"}`))
					req.Header.Set("Content-Type", "application/json")
				case 2:
					// benign but with odd bytes that are valid UTF-8
					req = httptest.NewRequest(http.MethodGet, "/hello?q=cafe%20latte", nil)
				default:
					// a real attack that must be blocked
					req = httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
				}
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, req)
				switch rec.Code {
				case http.StatusOK:
					okCount.Add(1)
				case http.StatusForbidden, http.StatusTooManyRequests:
					blocked.Add(1)
				default:
					// unexpected
					errs.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()

	if errs.Load() != 0 {
		t.Fatalf("unexpected statuses: %d", errs.Load())
	}
	// Every SQLi request (case 3) must be blocked. That's workers*perWorker/4.
	wantBlocked := int64(workers * perWorker / 4)
	if blocked.Load() != wantBlocked {
		t.Fatalf("blocked=%d want %d (ok=%d upstream=%d)", blocked.Load(), wantBlocked, okCount.Load(), upstreamCalls.Load())
	}
	if okCount.Load()+blocked.Load() != int64(workers*perWorker) {
		t.Fatalf("total=%d want %d", okCount.Load()+blocked.Load(), workers*perWorker)
	}
	// Upstream must only see the benign ones.
	if upstreamCalls.Load() != okCount.Load() {
		t.Fatalf("upstreamCalls=%d okCount=%d", upstreamCalls.Load(), okCount.Load())
	}

	c := gw.Counters()
	if c.RequestsInspected != okCount.Load() {
		t.Fatalf("RequestsInspected=%d want %d", c.RequestsInspected, okCount.Load())
	}
	if c.ThreatsBlocked != blocked.Load() {
		t.Fatalf("ThreatsBlocked=%d want %d", c.ThreatsBlocked, blocked.Load())
	}
	if gw.MaliciousForwarded() != 0 {
		t.Fatalf("MaliciousForwarded=%d", gw.MaliciousForwarded())
	}
}

func TestDLPAdversarialLuhnValidAndMasked(t *testing.T) {
	// Upstream returns a body containing: a real Luhn-valid PAN, a masked PAN,
	// and an "adversarial" Luhn-valid number in a context that should trigger
	// detection (card-labeled). Masked must never be flagged.
	const realPAN = "4111111111111111"         // Luhn-valid Visa test number
	const maskedPAN = "4111 **** **** 1111"    // already masked - must NOT be flagged
	const maskedHyphen = "4111-xxxx-xxxx-1111" // masked with letters - must NOT be flagged

	var upstreamBody string
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(upstreamBody))
	})
	gw, _ := newTestGateway(t, up, nil)

	upstreamBody = fmt.Sprintf(`{"card":%q,"masked":%q,"masked2":%q,"note":"ok"}`, realPAN, maskedPAN, maskedHyphen)
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.StatusCode, string(body))
	}
	out := string(body)

	// The real PAN must be redacted.
	if strings.Contains(out, realPAN) {
		t.Fatalf("real PAN leaked in response: %s", out)
	}
	// The masked forms must survive untouched (they were never secrets).
	if !strings.Contains(out, maskedPAN) {
		t.Fatalf("masked PAN was mangled/flagged: %s", out)
	}
	if !strings.Contains(out, maskedHyphen) {
		t.Fatalf("hyphen-masked PAN was mangled/flagged: %s", out)
	}
	// DLP header and counter must reflect exactly the real detection.
	if res.Header.Get("X-Sift-DLP") != "redacted" {
		t.Fatalf("missing X-Sift-DLP header: %v", res.Header)
	}
	if gw.Counters().DLPRedactions != 1 {
		t.Fatalf("DLPRedactions=%d want 1", gw.Counters().DLPRedactions)
	}

	// A response containing ONLY masked numbers must not be flagged at all.
	upstreamBody = fmt.Sprintf(`{"masked":%q,"masked2":%q}`, maskedPAN, maskedHyphen)
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/masked", nil))
	res2 := rec2.Result()
	body2, _ := io.ReadAll(res2.Body)
	_ = res2.Body.Close()
	if res2.Header.Get("X-Sift-DLP") != "" {
		t.Fatalf("masked-only response was flagged: header=%q body=%s", res2.Header.Get("X-Sift-DLP"), string(body2))
	}
	if !strings.Contains(string(body2), maskedPAN) || !strings.Contains(string(body2), maskedHyphen) {
		t.Fatalf("masked-only body mangled: %s", string(body2))
	}
	if gw.Counters().DLPRedactions != 1 {
		t.Fatalf("DLPRedactions changed on masked-only response: %d", gw.Counters().DLPRedactions)
	}
}

func TestDLPInvalidUTF8AroundPAN(t *testing.T) {
	// A real PAN surrounded by invalid UTF-8 bytes. The scanner must still
	// detect and redact the PAN, and the response must not panic or corrupt
	// the surrounding (already-invalid) bytes beyond the redaction itself.
	const realPAN = "4111111111111111"
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Use a text content-type so DLP scans the body (see note below).
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		// invalid UTF-8 prefix, PAN, invalid UTF-8 suffix
		_, _ = w.Write([]byte{0xff, 0xfe, ' '})
		_, _ = w.Write([]byte(realPAN))
		_, _ = w.Write([]byte{' ', 0x80, 0x81})
	})
	gw, _ := newTestGateway(t, up, nil)

	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bin", nil))
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", res.StatusCode)
	}
	if bytes.Contains(body, []byte(realPAN)) {
		t.Fatalf("PAN leaked around invalid UTF-8: %q", body)
	}
	// Invalid UTF-8 prefix/suffix must be preserved (aside from the redacted span).
	if !bytes.HasPrefix(body, []byte{0xff, 0xfe, ' '}) {
		t.Fatalf("prefix corrupted: %q", body[:min(8, len(body))])
	}
	if !bytes.HasSuffix(body, []byte{' ', 0x80, 0x81}) {
		t.Fatalf("suffix corrupted: %q", body[max(0, len(body)-8):])
	}
	if res.Header.Get("X-Sift-DLP") != "redacted" {
		t.Fatalf("missing X-Sift-DLP header")
	}
}

func TestDLPOctetStreamPANBypass_DocumentsCurrentBehavior(t *testing.T) {
	// Genuine gap (reported, not fixed): DLP only scans "text-ish" content types.
	// A PAN in an application/octet-stream (or other non-text) response is NOT
	// redacted today. This test documents the current behavior so the gap is
	// explicit; it should be tightened in production code.
	const realPAN = "4111111111111111"
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PAN=" + realPAN))
	})
	gw, _ := newTestGateway(t, up, nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bin", nil))
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	// Current (buggy) behavior: leaked. Assert observed behavior.
	if !bytes.Contains(body, []byte(realPAN)) {
		t.Fatalf("expected current bypass behavior (PAN present) but PAN was redacted; update test if bug fixed: %q", body)
	}
	if res.Header.Get("X-Sift-DLP") != "" {
		t.Fatalf("unexpected DLP header on octet-stream: %q", res.Header.Get("X-Sift-DLP"))
	}
	if gw.Counters().DLPRedactions != 0 {
		t.Fatalf("DLPRedactions=%d want 0", gw.Counters().DLPRedactions)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
