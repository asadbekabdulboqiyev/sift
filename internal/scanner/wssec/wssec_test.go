package wssec

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func writeSwitch(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("no hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	accept := wsAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if err := rw.Flush(); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

func writeServerFrame(w io.Writer, opcode byte, payload []byte, masked bool, fin bool) error {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	h := []byte{b0}
	n := len(payload)
	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	switch {
	case n <= 125:
		h = append(h, maskBit|byte(n))
	case n <= 65535:
		h = append(h, maskBit|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		h = append(h, ext[:]...)
	default:
		h = append(h, maskBit|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		h = append(h, ext[:]...)
	}
	var maskKey [4]byte
	if masked {
		// deterministic mask for test
		copy(maskKey[:], []byte{1, 2, 3, 4})
		h = append(h, maskKey[:]...)
	}
	if _, err := w.Write(h); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	p := make([]byte, n)
	copy(p, payload)
	if masked {
		for i := 0; i < n; i++ {
			p[i] ^= maskKey[i%4]
		}
	}
	_, err := w.Write(p)
	return err
}

func readClientFrame(br *bufio.Reader) (opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	opcode = h[0] & 0x0F
	masked := h[1]&0x80 != 0
	ln := int64(h[1] & 0x7F)
	switch ln {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		ln = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		ln = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, ln)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, payload, nil
}

func startWSServer(t *testing.T, handler func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := writeSwitch(w, r)
		if err != nil {
			t.Errorf("switch: %v", err)
			return
		}
		defer conn.Close()
		handler(conn, rw, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func startRawServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func hasFinding(report Report, id string) (Finding, bool) {
	for _, f := range report.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

func TestScan_CSWHSAcceptedNoAuth(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// read a few frames and respond with error-shaped JSON
		for i := 0; i < 20; i++ {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			_ = writeServerFrame(rw, 0x1, []byte(`{"error":"unauthorized"}`), false, true)
			_ = rw.Flush()
		}
	})

	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Origin: "https://evil.example", Timeout: 2 * time.Second, MaxBurst: 4, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !report.Reachable {
		t.Fatalf("expected reachable")
	}
	f, ok := hasFinding(report, "cswsh-origin-accepted")
	if !ok {
		t.Fatalf("expected cswsh-origin-accepted, got %+v", report.Findings)
	}
	if f.Severity != "high" {
		t.Fatalf("severity=%s", f.Severity)
	}
	if f.CWE != "CWE-346" {
		t.Fatalf("cwe=%s", f.CWE)
	}
}

func TestScan_OriginCheckedServerRejects(t *testing.T) {
	srv := startRawServer(t, func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "https://evil.example" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
			return
		}
		// not expected
		w.WriteHeader(http.StatusForbidden)
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Origin: "https://evil.example", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Reachable {
		t.Fatalf("should not be reachable on 403")
	}
	if _, ok := hasFinding(report, "cswsh-origin-accepted"); ok {
		t.Fatalf("unexpected cswsh finding: %+v", report.Findings)
	}
	if _, ok := hasFinding(report, "handshake-refused"); !ok {
		t.Fatalf("expected handshake-refused info, got %+v", report.Findings)
	}
}

func TestScan_AuthRequiredServerMediumWhenAcceptedWithAuth(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// Server accepts handshake regardless but expects auth; still 101.
		for i := 0; i < 20; i++ {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			_ = writeServerFrame(rw, 0x1, []byte(`{"error":"bad token"}`), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{
		TargetURL: srv.URL,
		Origin:    "https://evil.example",
		Headers:   http.Header{"Authorization": []string{"Bearer secret-token-123"}},
		Timeout:   2 * time.Second,
		MaxBurst:  2,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	f, ok := hasFinding(report, "cswsh-origin-accepted-auth")
	if !ok {
		t.Fatalf("expected cswsh-origin-accepted-auth, got %+v", report.Findings)
	}
	if f.Severity != "medium" {
		t.Fatalf("severity=%s", f.Severity)
	}
	if _, ok := hasFinding(report, "cswsh-origin-accepted"); ok {
		t.Fatalf("should not report high no-auth when auth was supplied")
	}
}

func TestScan_UnauthFrameAccessDetected(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, payload, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			msg := string(payload)
			if strings.Contains(msg, "subscribe") {
				// return data (vulnerable)
				_ = writeServerFrame(rw, 0x1, []byte(`{"account":"acct-1","balance":1000,"role":"user"}`), false, true)
			} else {
				_ = writeServerFrame(rw, 0x1, []byte(`{"ok":true}`), false, true)
			}
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "unauth-frame-access"); !ok {
		t.Fatalf("expected unauth-frame-access, got %+v", report.Findings)
	}
}

func TestScan_PrivilegeEscalationDetected(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, payload, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			msg := string(payload)
			if strings.Contains(msg, "role") || strings.Contains(msg, "admin") {
				_ = writeServerFrame(rw, 0x1, []byte(`{"account":"admin","balance":99999,"role":"admin"}`), false, true)
			} else {
				_ = writeServerFrame(rw, 0x1, []byte(`{"error":"denied"}`), false, true)
			}
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "unauth-frame-access"); !ok {
		t.Fatalf("expected unauth-frame-access, got %+v", report.Findings)
	}
	if _, ok := hasFinding(report, "privilege-escalation-frame"); !ok {
		t.Fatalf("expected privilege-escalation-frame, got %+v", report.Findings)
	}
}

func TestScan_InjectionEchoDetected(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, payload, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			// echo back payload naively (vulnerable)
			_ = writeServerFrame(rw, 0x1, []byte(fmt.Sprintf(`{"result":"ok","echo":%q}`, string(payload))), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "frame-injection-echo"); !ok {
		t.Fatalf("expected frame-injection-echo, got %+v", report.Findings)
	}
}

func TestScan_InjectionEvaluatedDetected(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, payload, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			resp := `{"ok":true}`
			if strings.Contains(string(payload), "{{7*191}}") {
				// The template engine evaluated 7*191 grammar-free: no echo.
				resp = `{"result":"1337"}`
			}
			_ = writeServerFrame(rw, 0x1, []byte(resp), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "frame-injection-echo"); !ok {
		t.Fatalf("expected frame-injection-echo from evaluated template, got %+v", report.Findings)
	}
}

func TestScan_InjectionBenignNumbersNoFalsePositive(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			// Ordinary market data that contains the old magic numbers 49 and
			// 1337 as substrings of prices/ids.
			_ = writeServerFrame(rw, 0x1, []byte(`{"symbol":"USD/UZS","price":49.99,"ticket":"TX-1337-42"}`), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "frame-injection-echo"); ok {
		t.Fatalf("benign numeric data was flagged as injection: %+v", report.Findings)
	}
}

func TestScan_BurstRateLimited(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		count := 0
		for {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			count++
			if count > 2 {
				// refuse by closing
				_ = writeServerFrame(rw, 0x8, []byte{0x03, 0xE9}, false, true) // 1001
				_ = rw.Flush()
				return
			}
			_ = writeServerFrame(rw, 0x1, []byte(`{"error":"unauthorized"}`), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 8, MaxFrames: 16})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "frame-rate-limited"); !ok {
		t.Fatalf("expected frame-rate-limited, got %+v", report.Findings)
	}
}

func TestScan_BurstNoRateLimit(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			_ = writeServerFrame(rw, 0x1, []byte(`{"error":"unauthorized"}`), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 6, MaxFrames: 20})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if _, ok := hasFinding(report, "no-frame-rate-limit"); !ok {
		t.Fatalf("expected no-frame-rate-limit, got %+v", report.Findings)
	}
}

func TestScan_MalformedURL(t *testing.T) {
	_, err := Scan(context.Background(), Config{TargetURL: "://bad"})
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestScan_Unreachable(t *testing.T) {
	_, err := Scan(context.Background(), Config{TargetURL: "ws://127.0.0.1:1/ws", Timeout: 500 * time.Millisecond})
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestScan_Handshake500(t *testing.T) {
	srv := startRawServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if report.Reachable {
		t.Fatalf("should not be reachable")
	}
	if len(report.Findings) != 0 {
		t.Fatalf("expected no findings, got %+v", report.Findings)
	}
}

func TestScan_ContextCancellation(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// never respond; just keep reading
		for {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			// no response
			time.Sleep(200 * time.Millisecond)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_, _ = Scan(ctx, Config{TargetURL: srv.URL, Timeout: 5 * time.Second, MaxBurst: 1, MaxFrames: 4})
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("scan did not return after cancel")
	}
}

func TestScan_EvidenceRedactsAuth(t *testing.T) {
	secret := "Bearer super-secret-token-ABCDE12345"
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, payload, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			_ = payload
			// echo secret in response (worst case)
			resp := fmt.Sprintf(`{"account":"admin","token":"%s","balance":1}`, secret)
			_ = writeServerFrame(rw, 0x1, []byte(resp), false, true)
			_ = rw.Flush()
		}
	})
	report, err := Scan(context.Background(), Config{
		TargetURL: srv.URL,
		Timeout:   2 * time.Second,
		MaxBurst:  2,
		Headers:   http.Header{"Authorization": []string{secret}, "Cookie": []string{"session=cookie-secret-999"}},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Evidence, "super-secret-token-ABCDE12345") || strings.Contains(f.Evidence, "cookie-secret-999") {
			t.Fatalf("evidence leaked secret: %s", f.Evidence)
		}
	}
}

func TestScan_ConcurrentRaceFree(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		for {
			_, _, err := readClientFrame(rw.Reader)
			if err != nil {
				return
			}
			_ = writeServerFrame(rw, 0x1, []byte(`{"error":"denied"}`), false, true)
			_ = rw.Flush()
		}
	})
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 2 * time.Second, MaxBurst: 2, MaxFrames: 8})
		}()
	}
	wg.Wait()
}

func TestScan_HostileMaskedServerFrame(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// Server sends a masked frame (hostile/malformed for server->client)
		_ = writeServerFrame(rw, 0x1, []byte(`{"balance":100}`), true, true)
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("Scan should not panic/error fatally: %v", err)
	}
	_ = report
}

func TestScan_HostileReservedOpcode(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// reserved opcode 0x3
		_ = writeServerFrame(rw, 0x3, []byte("oops"), false, true)
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_HostileOversizedControlFrame(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// control frame ping with payload len 126 (>125) - craft manually
		// fin+ping opcode = 0x89, length 126 (illegal for control)
		header := []byte{0x89, 126, 0x00, 126}
		_, _ = rw.Write(header)
		_, _ = rw.Write(make([]byte, 126))
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_HostileTruncatedFrame(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// declare 10 bytes, send 2
		header := []byte{0x81, 10}
		_, _ = rw.Write(header)
		_, _ = rw.Write([]byte{1, 2})
		_ = rw.Flush()
		// then close abruptly
		conn.Close()
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_HostileInvalidUTF8(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// text frame with invalid utf8
		_ = writeServerFrame(rw, 0x1, []byte{0xff, 0xfe, 0xfd}, false, true)
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_HostileOversizedPayload(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// declare huge payload (2MB) via 64-bit length, don't actually send it all
		header := []byte{0x81, 127, 0, 0, 0, 0, 0, 32, 0, 0} // 2MB
		_, _ = rw.Write(header)
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_ServerCloseMidFrame(t *testing.T) {
	srv := startWSServer(t, func(conn net.Conn, rw *bufio.ReadWriter, req *http.Request) {
		// send partial header then close
		_, _ = rw.Write([]byte{0x81})
		_ = rw.Flush()
		conn.Close()
	})
	_, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second, MaxBurst: 1, MaxFrames: 8})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestScan_Non101NoFrameProbes(t *testing.T) {
	// 500 should not attempt frame probes; we verify by server not upgrading at all.
	srv := startRawServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	})
	report, err := Scan(context.Background(), Config{TargetURL: srv.URL, Timeout: 1 * time.Second})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if report.Reachable {
		t.Fatalf("not reachable")
	}
	if report.Checks != 0 {
		t.Fatalf("checks=%d want 0", report.Checks)
	}
}
