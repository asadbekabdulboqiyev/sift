// flood_test.go - adversarial flood, spoofed-key, stalled-upstream and
// clean-shutdown proofs for the shield gateway. Everything here runs under
// -race; the assertions are about boundedness and liveness, never timing
// beyond generous ceilings.
package shield

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// waitGoroutines polls until the goroutine count drops to want (or fails).
func waitGoroutines(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	t.Fatalf("goroutine leak: got %d want <= %d\n%s", runtime.NumGoroutine(), want, buf[:n])
}

func mirrorRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/pay", strings.NewReader(`{"amount":1,"note":"flood"}`))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// TestMirrorShedsWhenPoolSaturatedO1 proves the shed path is O(1): with every
// inspection token held, a flood is shed without copying the request, without
// blocking the 202, and without touching the queue.
func TestMirrorShedsWhenPoolSaturatedO1(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(c *Config) {
		c.Mode = "mirror"
		c.Workers = 1
		c.MirrorQueue = 2
	})

	// Hold every token: the pool is saturated deterministically.
	for i := 0; i < cap(gw.mirrorSlots); i++ {
		gw.mirrorSlots <- struct{}{}
	}

	const flood = 300
	start := time.Now()
	for i := 0; i < flood; i++ {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, mirrorRequest())
		if rec.Code != http.StatusAccepted {
			t.Fatalf("shed response status = %d, want 202", rec.Code)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("shedding %d requests took %v: the shed path is not O(1)", flood, elapsed)
	}
	if got := gw.Counters().MirrorShed; got != flood {
		t.Fatalf("mirror_shed = %d, want %d", got, flood)
	}
	if n := len(gw.mirrorCh); n != 0 {
		t.Fatalf("shed requests were enqueued: mirrorCh len = %d", n)
	}
	// The counter is part of the published status snapshot.
	raw, err := json.Marshal(gw.Counters())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mirror_shed"`) {
		t.Fatalf("status snapshot has no mirror_shed: %s", raw)
	}

	// One token back: the next request is accepted instead of shed.
	<-gw.mirrorSlots
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, mirrorRequest())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := gw.Counters().MirrorShed; got != flood {
		t.Fatalf("mirror_shed grew after a free token: %d", got)
	}
}

// TestMirrorFloodStaysBounded hammers mirror mode from many goroutines and
// checks the queue/slots never exceed their capacity and no request panics.
func TestMirrorFloodStaysBounded(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(c *Config) {
		c.Mode = "mirror"
		c.Workers = 2
		c.MirrorQueue = 8
	})
	const workers, perWorker = 32, 100
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, mirrorRequest())
				if rec.Code != http.StatusAccepted {
					t.Errorf("status = %d", rec.Code)
					return
				}
			}
		}()
	}
	wg.Wait()
	if n := len(gw.mirrorSlots); n > cap(gw.mirrorSlots) {
		t.Fatalf("slots over capacity: %d", n)
	}
	if n := len(gw.mirrorCh); n > cap(gw.mirrorCh) {
		t.Fatalf("queue over capacity: %d", n)
	}
	shed := gw.Counters().MirrorShed
	// Wait for the workers to drain what was enqueued.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(gw.mirrorCh) > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if processed := int64(workers*perWorker) - shed; processed < 0 {
		t.Fatalf("shed %d exceeds the flood size", shed)
	}
}

// TestSpoofedKeyFloodBounded drives 100k unique spoofed client keys through the
// burst tracker and the ban LRU and asserts both stay hard-bounded.
func TestSpoofedKeyFloodBounded(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(c *Config) {
		// Even an absurd configured capacity is clamped to the hard ceiling.
		c.BanCapacity = 1 << 20
		c.BurstThreshold = 4
	})
	if gw.banCapacity != maxBanCapacity {
		t.Fatalf("ban capacity = %d, want clamped %d", gw.banCapacity, maxBanCapacity)
	}

	const n = 100000
	for i := 0; i < n; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		gw.checkBurst(ip, "POST", "/transfer")
		gw.ban(ip)
		if i%4096 == 0 {
			assertBounded(t, gw)
		}
	}
	assertBounded(t, gw)
}

// TestSpoofedKeyFloodConcurrent is the same bound under concurrent mutation.
func TestSpoofedKeyFloodConcurrent(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), func(c *Config) {
		c.BanCapacity = 256
		c.BurstThreshold = 4
	})
	const workers, perWorker = 8, 5000
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ip := fmt.Sprintf("10.%d.%d.%d", w, (i>>8)&0xff, i&0xff)
				gw.checkBurst(ip, "POST", "/pay")
				gw.ban(ip)
			}
		}(w)
	}
	wg.Wait()
	assertBounded(t, gw)
}

// assertBounded checks every adversarial key map against its hard cap.
func assertBounded(t *testing.T, gw *Gateway) {
	t.Helper()
	gw.burstMu.Lock()
	bursts := len(gw.bursts)
	gw.burstMu.Unlock()
	if bursts > maxBurstKeys {
		t.Fatalf("burst tracker grew to %d (cap %d)", bursts, maxBurstKeys)
	}
	gw.banMu.Lock()
	banned := len(gw.banEntries)
	order := gw.banOrder.size
	capacity := gw.banCapacity
	gw.banMu.Unlock()
	if banned > capacity || order > capacity {
		t.Fatalf("ban LRU grew to entries=%d order=%d (cap %d)", banned, order, capacity)
	}
	if capacity > maxBanCapacity {
		t.Fatalf("ban capacity %d exceeds the hard cap %d", capacity, maxBanCapacity)
	}
}

// TestBurstEvictionIsDeterministicFIFO proves the oldest inserted key is the
// one evicted when the cap is reached.
func TestBurstEvictionIsDeterministicFIFO(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil)
	key := func(i int) string { return fmt.Sprintf("192.0.2.%d", i%256) + fmt.Sprintf("-%d", i) }
	for i := 0; i < maxBurstKeys; i++ {
		gw.checkBurst(key(i), "POST", "/pay")
	}
	gw.checkBurst(key(maxBurstKeys), "POST", "/pay")
	gw.burstMu.Lock()
	_, firstStillThere := gw.bursts[burstKey{ip: key(0), method: "POST", path: "/pay"}]
	size := len(gw.bursts)
	gw.burstMu.Unlock()
	if firstStillThere {
		t.Fatalf("oldest key was not evicted")
	}
	if size > maxBurstKeys {
		t.Fatalf("map size %d exceeds cap %d", size, maxBurstKeys)
	}
}

// TestNewHTTPServerHardenedDefaults pins the reverse-proxy server and
// transport hardening.
func TestNewHTTPServerHardenedDefaults(t *testing.T) {
	srv := NewHTTPServer("127.0.0.1:0", http.NotFoundHandler(), ServerOptions{})
	if srv.ReadHeaderTimeout != DefaultReadHeaderTimeout ||
		srv.ReadTimeout != DefaultReadTimeout ||
		srv.WriteTimeout != DefaultWriteTimeout ||
		srv.IdleTimeout != DefaultIdleTimeout ||
		srv.MaxHeaderBytes != DefaultMaxHeaderBytes {
		t.Fatalf("server defaults not applied: %+v", srv)
	}
	custom := NewHTTPServer("127.0.0.1:0", http.NotFoundHandler(), ServerOptions{
		ReadHeaderTimeout: 5 * time.Millisecond,
		MaxHeaderBytes:    4096,
	})
	if custom.ReadHeaderTimeout != 5*time.Millisecond || custom.MaxHeaderBytes != 4096 ||
		custom.WriteTimeout != DefaultWriteTimeout {
		t.Fatalf("server overrides not applied: %+v", custom)
	}
	tr := HardenedTransport()
	if tr.ResponseHeaderTimeout != DefaultResponseHeaderTimeout ||
		tr.MaxConnsPerHost != DefaultMaxConnsPerHost ||
		tr.MaxIdleConnsPerHost != DefaultMaxIdleConnsPerHost {
		t.Fatalf("transport not hardened: %+v", tr)
	}
}

// TestSlowlorisHeaderTimeout proves a trickled header cannot hold a connection
// past ReadHeaderTimeout.
func TestSlowlorisHeaderTimeout(t *testing.T) {
	srv := NewHTTPServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), ServerOptions{
		ReadHeaderTimeout: 60 * time.Millisecond,
		ReadTimeout:       200 * time.Millisecond,
		WriteTimeout:      200 * time.Millisecond,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: "); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	buf := make([]byte, 256)
	for {
		_, err := conn.Read(buf)
		if err != nil {
			break
		}
		if time.Since(start) > time.Second {
			t.Fatalf("server kept the stalled header open for %v", time.Since(start))
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("header timeout took %v, want well under the 10s default", elapsed)
	}
}

// TestStalledUpstreamTimesOut proves a stalled upstream is cut off by
// ResponseHeaderTimeout and answered with 502 instead of pinning the handler.
func TestStalledUpstreamTimesOut(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{
		Upstream: u,
		Client:   &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 40 * time.Millisecond}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	start := time.Now()
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/slow", nil))
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("stalled upstream pinned the handler for %v", elapsed)
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

// TestCloseUnderFloodDrainsWorkers closes the gateway while mirror traffic is
// flowing and requires every worker goroutine to exit.
func TestCloseUnderFloodDrainsWorkers(t *testing.T) {
	before := runtime.NumGoroutine()
	u, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{Upstream: u, Mode: "mirror", Workers: 4, MirrorQueue: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					gw.ServeHTTP(httptest.NewRecorder(), mirrorRequest())
				}
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	waitGoroutines(t, before+2)
}

// TestConcurrentCloseAndTrafficNoPanic calls Close while requests are still
// being served: the mirror channel is never closed, so no send can panic.
func TestConcurrentCloseAndTrafficNoPanic(t *testing.T) {
	u, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{Upstream: u, Mode: "mirror", Workers: 2, MirrorQueue: 8})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 200; k++ {
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, mirrorRequest())
				if rec.Code != http.StatusAccepted {
					t.Errorf("status = %d", rec.Code)
					return
				}
			}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

// TestGluttonyFloodReceiptsBounded keeps the deception path bounded: a flood of
// attacks is swallowed, the receipt ring stays capped and the counters are exact.
func TestGluttonyFloodReceiptsBounded(t *testing.T) {
	gw, _ := newTestGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("gluttony dialed upstream")
		w.WriteHeader(http.StatusOK)
	}), func(c *Config) {
		c.Gluttony = true
		c.MaxForensicEvents = 16
	})
	const n = 500
	for i := 0; i < n; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("gluttony status = %d", rec.Code)
		}
	}
	if c := gw.Counters(); c.AttacksSwallowed != n {
		t.Fatalf("attacks swallowed = %d, want %d", c.AttacksSwallowed, n)
	}
	if got := len(gw.Receipts()); got > 16 {
		t.Fatalf("receipt ring grew to %d (cap 16)", got)
	}
}
