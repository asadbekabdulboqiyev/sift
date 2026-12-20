package fapi

import (
	"context"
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

func TestAuditTokenTruncatedAndMalformedJWTs(t *testing.T) {
	cases := []struct {
		name string
		tok  string
	}{
		{name: "empty", tok: ""},
		{name: "one-part", tok: "a"},
		{name: "two-parts", tok: "a.b"},
		{name: "four-parts", tok: "a.b.c.d"},
		{name: "trailing-dot", tok: "a.b.c."},
		{name: "leading-dot", tok: ".a.b.c"},
		{name: "only-dots", tok: "..."},
		{name: "two-dots-empty-segments", tok: ".."},
		{name: "whitespace-only", tok: "   \t\n  "},
		{name: "three-parts-but-empty", tok: " . . "},
		{name: "many-parts", tok: "a.b.c.d.e.f"},
		{name: "dot-only-middle", tok: "eyJhbGciOiJub25lIn0.."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Must not panic.
			findings := AuditToken(tc.tok)
			// Malformed shape should produce a malformed-jwt finding (or at least not panic).
			// For cases that are not 3 parts, expect malformed-jwt.
			parts := strings.Split(strings.TrimSpace(tc.tok), ".")
			if len(parts) != 3 {
				if len(findings) == 0 {
					t.Fatalf("expected malformed-jwt finding for %q", tc.tok)
				}
				if findings[0].Kind != "malformed-jwt" {
					t.Fatalf("expected malformed-jwt kind, got %+v", findings)
				}
			}
		})
	}
}

func TestAuditTokenInvalidBase64URLSegments(t *testing.T) {
	cases := []struct {
		name        string
		tok         string
		wantMalform bool
	}{
		// Bad header: header decode fails -> malformed-jwt.
		{name: "bad-header-base64", tok: "%%%." + b64.EncodeToString([]byte(`{"sub":"a"}`)) + ".sig", wantMalform: true},
		// Bad payload but valid header: header parses, payload decode fails later; no panic.
		{name: "bad-payload-base64", tok: b64.EncodeToString([]byte(`{"alg":"HS256"}`)) + ".%%%.sig", wantMalform: false},
		// Bad signature but valid header/payload: header parses; weakSecret may fail to decode sig.
		{name: "bad-sig-base64", tok: b64.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + b64.EncodeToString([]byte(`{"sub":"a","exp":1999999999}`)) + ".%%%", wantMalform: false},
		// Padding in base64url segment: Go's RawURLEncoding rejects '=' padding.
		{name: "padding-in-header", tok: "eyJhbGciOiJIUzI1NiJ9==." + b64.EncodeToString([]byte(`{"sub":"a"}`)) + ".c2ln", wantMalform: true},
		{name: "unicode-segments", tok: "ábć." + b64.EncodeToString([]byte(`{"sub":"a"}`)) + ".c2ln", wantMalform: true},
		{name: "null-bytes", tok: "a\x00b.c.d", wantMalform: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := AuditToken(tc.tok)
			if len(findings) == 0 {
				t.Fatalf("expected at least one finding for invalid token %q", tc.name)
			}
			if tc.wantMalform {
				if findings[0].Kind != "malformed-jwt" {
					t.Fatalf("expected malformed-jwt, got %+v", findings)
				}
			} else {
				// Valid header but broken other segments: must not panic; should still report header-based findings.
				if findings[0].Kind == "" {
					t.Fatalf("empty finding kind: %+v", findings)
				}
			}
		})
	}
}

func TestAuditTokenAlgNoneVariants(t *testing.T) {
	cases := []struct {
		name string
		alg  string
	}{
		{name: "lowercase-none", alg: "none"},
		{name: "uppercase-NONE", alg: "NONE"},
		{name: "mixed-NoNe", alg: "NoNe"},
		{name: "nOnE", alg: "nOnE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]any{"alg": tc.alg, "typ": "JWT"}
			payload := map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
			tok := encodeJSON(header) + "." + encodeJSON(payload) + "."
			findings := AuditToken(tok)
			found := false
			for _, f := range findings {
				if f.Kind == "alg-none" {
					found = true
					if f.Severity != "high" {
						t.Fatalf("alg-none severity = %q", f.Severity)
					}
				}
			}
			if !found {
				t.Fatalf("alg-none not detected for alg=%q: %+v", tc.alg, findings)
			}
		})
	}
}

func TestAuditTokenHostileKidValues(t *testing.T) {
	kids := []string{
		"../../../../dev/null",
		"../../../etc/passwd",
		"' OR '1'='1",
		"kid\"; DROP TABLE keys;--",
		"/etc/passwd",
		"..\\..\\windows\\system32",
		"key' UNION SELECT 'secret'--",
		"normal/../../pwned",
	}
	for i, kid := range kids {
		kid := kid
		t.Run(fmt.Sprintf("kid-%d", i), func(t *testing.T) {
			tok := hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": kid}, map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix()}, "not-in-dict-xyz-123")
			findings := AuditToken(tok)
			found := false
			for _, f := range findings {
				if f.Kind == "kid-injection-vector" {
					found = true
					// Evidence should include the kid value (possibly Go-quoted/escaped).
					// Check a stable substring: the raw kid is fmt %q quoted in evidence.
					if !strings.Contains(f.Evidence, "kid=") {
						t.Fatalf("evidence missing kid=: %q", f.Evidence)
					}
					// The evidence uses fmt.Sprintf("kid=%q", kid) so check the %q form.
					quoted := fmt.Sprintf("%q", kid)
					if !strings.Contains(f.Evidence, quoted) {
						t.Fatalf("evidence missing quoted kid %s: %q", quoted, f.Evidence)
					}
				}
			}
			if !found {
				t.Fatalf("kid injection not flagged for %q: %+v", kid, findings)
			}
		})
	}
}

func TestAuditTokenHugeHeaderAndPayloadSegments(t *testing.T) {
	huge := strings.Repeat("A", 200000)
	header := map[string]any{"alg": "HS256", "typ": "JWT", "kid": huge}
	payload := map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix(), "blob": huge}
	tok := hs256(header, payload, "not-in-dict-xyz-123")

	done := make(chan []Finding, 1)
	go func() {
		done <- AuditToken(tok)
	}()
	select {
	case findings := <-done:
		// Should complete and not panic. The huge kid contains no injection chars,
		// so kid-injection-vector may not fire; but it must be well-formed.
		_ = findings
	case <-time.After(5 * time.Second):
		t.Fatal("AuditToken hung on huge segments")
	}
}

func TestAuditTokenHugeInvalidBase64Segment(t *testing.T) {
	// Huge but invalid base64 header - should fail decode quickly and not hang.
	huge := strings.Repeat("!", 200000)
	tok := huge + ".eyJzdWIiOiJ4In0.sig"
	done := make(chan []Finding, 1)
	go func() { done <- AuditToken(tok) }()
	select {
	case findings := <-done:
		if len(findings) == 0 || findings[0].Kind != "malformed-jwt" {
			t.Fatalf("expected malformed-jwt, got %+v", findings)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AuditToken hung on huge invalid base64")
	}
}

func TestAuditTokenMalformedJSONPayload(t *testing.T) {
	// Valid base64url but not JSON.
	header := b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	badPayload := b64.EncodeToString([]byte(`{not json`))
	tok := header + "." + badPayload + "." + b64.EncodeToString([]byte("sig"))
	findings := AuditToken(tok)
	// Header decodes fine; payload is not valid JSON. The function should not
	// panic. It may or may not report missing-exp (payload decode fails) - assert no panic
	// and that it returns some findings or at least a stable result.
	// Current implementation only inspects payload for exp/weak-secret; malformed payload
	// means decodeJSON fails and it skips exp checks. That's acceptable.
	_ = findings
}

func TestAuditTokenMalformedJSONHeader(t *testing.T) {
	header := b64.EncodeToString([]byte(`{"alg":`)) // truncated JSON
	payload := b64.EncodeToString([]byte(`{"sub":"x"}`))
	tok := header + "." + payload + ".sig"
	findings := AuditToken(tok)
	if len(findings) == 0 || findings[0].Kind != "malformed-jwt" {
		t.Fatalf("expected malformed-jwt for bad header JSON, got %+v", findings)
	}
}

func TestAuditTokenBinaryJunk(t *testing.T) {
	cases := []string{
		string([]byte{0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0xfd}),
		"\xff\xfe\xfd.abc.def",
		"aaa.bbb.\x00\x01\x02",
		strings.Repeat("\x00", 128),
		string([]byte{0x80, 0x81, 0x82}) + "." + string([]byte{0x83, 0x84}) + "." + string([]byte{0x85}),
	}
	for i, tok := range cases {
		t.Run(fmtIndex(i), func(t *testing.T) {
			findings := AuditToken(tok)
			if len(findings) == 0 {
				t.Fatalf("expected finding for binary junk token")
			}
			// Must not panic; malformed-jwt is the expected outcome.
			if findings[0].Kind != "malformed-jwt" {
				t.Fatalf("expected malformed-jwt, got %+v", findings)
			}
		})
	}
}

func fmtIndex(i int) string {
	return fmt.Sprintf("case-%d", i)
}

func TestAuditTokenWeakSecretWithNonASCIIJunk(t *testing.T) {
	// A token signed with a known weak secret but with non-ASCII junk in payload
	// should still be detected as weak if signature verifies.
	header := futureExp()
	payload := map[string]any{"sub": "al\xffice", "exp": time.Now().Add(time.Hour).Unix(), "name": "Jöhn \u0000 Dõe"}
	tok := hs256(header, payload, "secret")
	findings := AuditToken(tok)
	found := false
	for _, f := range findings {
		if f.Kind == "weak-hmac-secret" {
			found = true
		}
	}
	if !found {
		t.Fatalf("weak secret not detected with non-ASCII payload: %+v", findings)
	}
	if weakSecret(tok) != "secret" {
		t.Fatalf("weakSecret() missed non-ASCII payload token")
	}
}

func TestAuditTokenWeakSecretNonASCIISecretCandidatePath(t *testing.T) {
	// Ensure weakSecret doesn't panic on tokens with weird but HS256-valid structure.
	header := map[string]any{"alg": "HS256", "typ": "JWT"}
	payload := map[string]any{"sub": string([]byte{0xff, 0xfe, 0x00, 0x01}), "exp": time.Now().Add(time.Hour).Unix()}
	// Sign with a secret that is NOT in the dictionary but includes non-ASCII.
	secret := "pässwörd-\xff\xfe"
	tok := hs256(header, payload, secret)
	findings := AuditToken(tok)
	for _, f := range findings {
		if f.Kind == "weak-hmac-secret" {
			t.Fatalf("should not match unknown non-ASCII secret: %+v", findings)
		}
	}
	// Also verify the function is stable on a token whose signature is binary junk.
	badSigTok := encodeJSON(header) + "." + encodeJSON(payload) + "." + b64.EncodeToString([]byte{0x00, 0xff, 0x80, 0x90})
	_ = AuditToken(badSigTok)
}

func TestAuditTokenHS256AlgCaseAndNonHSAlg(t *testing.T) {
	// HS384/HS512 should be flagged as alg-hs (not weak-secret brute forced by this code path,
	// since weakSecret checks prefix "HS" and compares raw bytes).
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		tok := hs256(map[string]any{"alg": alg, "typ": "JWT"}, map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix()}, "secret")
		findings := AuditToken(tok)
		hasAlgHS := false
		for _, f := range findings {
			if f.Kind == "alg-hs" {
				hasAlgHS = true
			}
		}
		if !hasAlgHS {
			t.Fatalf("expected alg-hs for %s: %+v", alg, findings)
		}
	}
}

func TestForgeNoneWithMalformedTokens(t *testing.T) {
	// forgeNone should not panic on malformed inputs.
	cases := []string{"", "a", "a.b", "a.b.c.d", "...", "not-a-jwt"}
	for _, tok := range cases {
		_ = forgeNone(tok)
		_ = forgeHeader(tok, map[string]any{"kid": "x"})
		_ = resign(tok, "secret", func(m map[string]any) { m["x"] = 1 })
	}
}

func TestWeakSecretMalformedInputs(t *testing.T) {
	cases := []string{"", "a", "a.b", "a.b.c.d", "not-a-jwt", "...", "\xff\xfe.\x00.abc"}
	for _, tok := range cases {
		if got := weakSecret(tok); got != "" {
			t.Fatalf("weakSecret(%q) = %q, want empty", tok, got)
		}
	}
}

func TestScanConcurrentAuditTokenAndScan(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	srv := strictServer(genuine)
	defer srv.Close()

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n*2)

	// Concurrent AuditToken calls (offline) - should be race-safe.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok := genuine
			if i%2 == 0 {
				tok = hs256(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "../../etc/passwd"}, map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix()}, "secret")
			}
			findings := AuditToken(tok)
			if len(findings) == 0 {
				errs <- fmtErrorf("AuditToken returned no findings for i=%d", i)
			}
		}(i)
	}

	// Concurrent Scan calls against independent strict servers.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := Scan(context.Background(), Config{
				Token:                 genuine,
				ProtectedURL:          srv.URL + "/protected",
				AuthorizationEndpoint: srv.URL + "/authorize",
				MutationEndpoint:      srv.URL + "/mutate",
				Timeout:               5 * time.Second,
			})
			if err != nil {
				errs <- err
				return
			}
			if rep.Has("alg-none-accepted") {
				errs <- fmtErrorf("strict server reported alg-none-accepted")
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func fmtErrorf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

func TestScanProtectedURLReturnsGarbage(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")

	cases := []struct {
		name        string
		contentType string
		body        string
		status      int
	}{
		{name: "html-200", contentType: "text/html", body: "<html><body>OK</body></html>", status: 200},
		{name: "plain-text-200", contentType: "text/plain", body: "ok", status: 200},
		{name: "binary-200", contentType: "application/octet-stream", body: string([]byte{0x00, 0xff, 0x10, 0x80}), status: 200},
		{name: "truncated-json-200", contentType: "application/json", body: `{"status":"ok`, status: 200},
		{name: "html-401", contentType: "text/html", body: "<html>Unauthorized</html>", status: 401},
		{name: "empty-200", contentType: "application/json", body: "", status: 200},
		{name: "json-null-200", contentType: "application/json", body: "null", status: 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rep, err := Scan(ctx, Config{Token: genuine, ProtectedURL: srv.URL, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatalf("Scan returned transport error for %s: %v", tc.name, err)
			}
			if rep == nil {
				t.Fatal("nil report")
			}
			// We mainly assert no panic/hang and a sensible report.
			// For 200 responses, the scanner treats the genuine token as accepted
			// and proceeds with forged probes; forged probes also get 200 garbage,
			// so it may report acceptance findings. That's real behavior (server accepted forged tokens).
			// For 401 responses, it should note inconclusive.
			if tc.status == 401 {
				foundNote := false
				for _, n := range rep.Notes {
					if strings.Contains(n, "inconclusive") || strings.Contains(n, "HTTP 401") {
						foundNote = true
					}
				}
				if !foundNote {
					t.Fatalf("expected inconclusive note for 401 garbage response, got notes=%v findings=%+v", rep.Notes, rep.Findings)
				}
			}
		})
	}
}

func TestScanMutationEndpointReturnsGarbage(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Return garbage for OPTIONS and POST.
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>not an options response</html>"))
	}))
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{
		Token:            genuine,
		MutationEndpoint: srv.URL,
		Timeout:          2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	// No DPoP/Idempotency-Key headers advertised in garbage response => finding expected.
	if !rep.Has("dpop-not-advertised") {
		t.Fatalf("expected dpop-not-advertised for garbage OPTIONS response, got: %+v", rep.Findings)
	}
}

func TestScanAuthorizationEndpointReturnsGarbage(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Non-redirect garbage response.
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("garbage"))
	}))
	defer srv.Close()

	rep, err := Scan(context.Background(), Config{
		Token:                 genuine,
		AuthorizationEndpoint: srv.URL + "/authorize",
		Timeout:               2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	// Should not panic; may produce findings or notes depending on how redirect is interpreted.
	_ = rep
}

func TestScanContextCancellationMidScan(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")

	var reqCount atomic.Int32
	baselineDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n == 1 {
			// Baseline: genuine token accepted.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			close(baselineDone)
			return
		}
		// Block subsequent requests until client cancels.
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := Scan(ctx, Config{Token: genuine, ProtectedURL: srv.URL})
		errCh <- err
	}()

	select {
	case <-baselineDone:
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

func TestScanProtectedURLClosesConnection(t *testing.T) {
	genuine := hs256(futureExp(), map[string]any{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, "s3cr3t-high-entropy-value")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Partial response then close.
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"ok\":"))
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Scan(ctx, Config{Token: genuine, ProtectedURL: "http://" + ln.Addr().String(), Timeout: 2 * time.Second})
	if err == nil {
		// Go's HTTP client may read the partial body and return it (EOF on body read
		// can be surfaced differently depending on Content-Length handling). The key
		// property is no panic/hang and that we actually contacted the server.
		if conns.Load() == 0 {
			t.Fatal("server never accepted a connection")
		}
		t.Logf("Scan returned no error on truncated connection (Go HTTP client tolerated partial body); conns=%d", conns.Load())
		return
	}
	if conns.Load() == 0 {
		t.Fatal("server never accepted a connection")
	}
}
