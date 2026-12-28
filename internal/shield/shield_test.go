package shield

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/siem"
)

type fakeSink struct {
	mu     sync.Mutex
	events []siem.Event
}

func (f *fakeSink) Emit(_ context.Context, ev siem.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	return nil
}
func (f *fakeSink) Close(_ context.Context) error { return nil }
func (f *fakeSink) snapshot() []siem.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]siem.Event, len(f.events))
	copy(out, f.events)
	return out
}

func newTestGateway(t *testing.T, upstream http.Handler, cfg func(*Config)) (*Gateway, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Upstream: u}
	if cfg != nil {
		cfg(&c)
	}
	gw, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw, srv
}

func TestNormalPassThrough(t *testing.T) {
	var gotMethod, gotPath, gotQuery, gotBody, gotAuth string
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotBody = string(b)
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("X-Up", "1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	gw, _ := newTestGateway(t, up, nil)

	// GET
	req := httptest.NewRequest(http.MethodGet, "/hello?x=1&y=2", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	res := rec.Result()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d", res.StatusCode)
	}
	if gotPath != "/hello" || gotQuery != "x=1&y=2" {
		t.Fatalf("upstream saw path=%q query=%q", gotPath, gotQuery)
	}
	if res.Header.Get("X-Up") != "1" {
		t.Fatalf("missing upstream header")
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != `{"ok":true}` {
		t.Fatalf("body=%q", string(b))
	}

	// POST body preserved
	req2 := httptest.NewRequest(http.MethodPost, "/submit?a=b", strings.NewReader(`{"name":"ok"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer normal")
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("post status=%d", rec2.Code)
	}
	if gotMethod != http.MethodPost || gotBody != `{"name":"ok"}` || gotAuth != "Bearer normal" {
		t.Fatalf("upstream got method=%s body=%q auth=%q", gotMethod, gotBody, gotAuth)
	}
}

func TestSQLiBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&called, 1)
		w.WriteHeader(200)
	})
	gw, _ := newTestGateway(t, up, nil)

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	res := rec.Result()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d", res.StatusCode)
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called")
	}
	id := res.Header.Get("X-Sift-Shield-Id")
	if id == "" {
		t.Fatalf("missing X-Sift-Shield-Id")
	}
	var body map[string]string
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if body["shield_id"] != id || !strings.Contains(body["error"], "sqli") {
		t.Fatalf("body=%v", body)
	}
}

func TestBenignLookalikesNotBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&called, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	gw, _ := newTestGateway(t, up, nil)

	cases := []struct {
		name string
		req  *http.Request
	}{
		{"amount", httptest.NewRequest(http.MethodGet, "/pay?amount=1500", nil)},
		{"obrien", httptest.NewRequest(http.MethodGet, "/users?name=O%27Brien", nil)},
		{"union station", httptest.NewRequest(http.MethodPost, "/notes", strings.NewReader(`{"description":"meet at union station"}`))},
	}
	for _, tc := range cases {
		if tc.name == "union station" {
			tc.req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, tc.req)
		if rec.Code != 200 {
			t.Fatalf("%s blocked: status=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
	if atomic.LoadInt32(&called) != 3 {
		t.Fatalf("upstream calls=%d", called)
	}
}

func TestSSTIBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1) })
	gw, _ := newTestGateway(t, up, nil)

	req := httptest.NewRequest(http.MethodPost, "/render", strings.NewReader(`{"name":"{{7*7}}"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called")
	}
}

func TestPathTraversalBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1) })
	gw, _ := newTestGateway(t, up, nil)

	// encoded traversal in path/query
	req := httptest.NewRequest(http.MethodGet, "/files?path=..%2f..%2fetc/passwd", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called")
	}
}

func TestJWTNoneBlockedAndHS256Passes(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1); w.WriteHeader(200) })
	gw, _ := newTestGateway(t, up, nil)

	// alg none header: {"alg":"none","typ":"JWT"} => eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0
	noneJWT := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", "Bearer "+noneJWT)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("none status=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called on none")
	}

	// HS256 should pass
	hsJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig"
	req2 := httptest.NewRequest(http.MethodGet, "/api", nil)
	req2.Header.Set("Authorization", "Bearer "+hsJWT)
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("hs256 status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if atomic.LoadInt32(&called) != 1 {
		t.Fatalf("upstream calls=%d", called)
	}
}

func TestMassAssignmentBlockedAndNormalPasses(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&called, 1)
		w.WriteHeader(200)
	})
	gw, _ := newTestGateway(t, up, nil)

	bads := []string{
		`{"isAdmin":true}`,
		`{"role":"admin"}`,
		`{"balance":999999}`,
		`{"is_admin":true}`,
		`{"IsAdmin":true}`,
	}
	for _, b := range bads {
		req := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s got %d body=%s", b, rec.Code, rec.Body.String())
		}
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called for bad payloads: %d", called)
	}

	// normal transfer passes
	req := httptest.NewRequest(http.MethodPost, "/transfer", strings.NewReader(`{"amount":100,"account":"acct-1"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("normal transfer blocked: %d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&called) != 1 {
		t.Fatalf("upstream calls=%d", called)
	}
}

func TestRaceBurstBlocksConcurrentSpend(t *testing.T) {
	var upstreamCalls int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		time.Sleep(30 * time.Millisecond)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	gw, _ := newTestGateway(t, up, func(c *Config) {
		c.BurstThreshold = 4
		c.BurstWindow = 250 * time.Millisecond
	})

	const total = 20
	var wg sync.WaitGroup
	start := make(chan struct{})
	var blocked int32
	wg.Add(total)
	for i := 0; i < total; i++ {
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/transfer", strings.NewReader(`{"amount":1}`))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "10.0.0.1:12345"
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				atomic.AddInt32(&blocked, 1)
			}
		}()
	}
	close(start)
	wg.Wait()

	uc := atomic.LoadInt32(&upstreamCalls)
	bl := atomic.LoadInt32(&blocked)
	if bl < 1 {
		t.Fatalf("expected at least 1 blocked, got blocked=%d upstream=%d", bl, uc)
	}
	// Deterministic with mutex: should allow <= threshold within window.
	if uc > 4+2 { // small tolerance
		t.Fatalf("too many upstream calls: %d (blocked=%d)", uc, bl)
	}
	if int(uc)+int(bl) != total {
		t.Fatalf("mismatch total: upstream=%d blocked=%d", uc, bl)
	}
	// At least some got through (up to threshold)
	if uc < 1 {
		t.Fatalf("no upstream calls")
	}
}

func TestAuditEntryOnBlock(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1) })
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	gw, _ := newTestGateway(t, up, func(c *Config) { c.AuditPath = auditPath })

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req.RemoteAddr = "192.168.1.10:5555"
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}

	entries, err := authz.ReadAll(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries=%d", len(entries))
	}
	e := entries[0]
	if e.Action != "shield.block" {
		t.Fatalf("action=%q", e.Action)
	}
	if e.Allowed {
		t.Fatalf("expected allowed=false")
	}
	if e.Rule == "" {
		t.Fatalf("empty rule")
	}
	if e.Class != "shield" {
		t.Fatalf("class=%q", e.Class)
	}
	if len(e.IPs) != 1 || e.IPs[0] != "192.168.1.10" {
		t.Fatalf("ips=%v", e.IPs)
	}
	// hash chain verification
	copy := e
	copy.Hash = ""
	if e.Hash != authz.EntryDigest(copy) {
		t.Fatalf("hash mismatch: got %s want %s", e.Hash, authz.EntryDigest(copy))
	}
	if _, err := authz.Verify(auditPath); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestSIEMEventOnBlock(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	sink := &fakeSink{}
	gw, _ := newTestGateway(t, up, func(c *Config) { c.SIEM = sink })

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req.RemoteAddr = "10.0.0.5:1111"
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}
	id := rec.Result().Header.Get("X-Sift-Shield-Id")
	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("events=%d", len(events))
	}
	ev := events[0]
	if ev.Source != "sift.shield" {
		t.Fatalf("source=%q", ev.Source)
	}
	if ev.Fields["shield_id"] != id {
		t.Fatalf("shield_id mismatch: ev=%q header=%q", ev.Fields["shield_id"], id)
	}
	if ev.Fields["rule"] != "sqli" {
		t.Fatalf("rule=%q", ev.Fields["rule"])
	}
	if ev.Fields["path"] != "/search" {
		t.Fatalf("path=%q", ev.Fields["path"])
	}
	if ev.Fields["client_ip"] != "10.0.0.5" {
		t.Fatalf("client_ip=%q", ev.Fields["client_ip"])
	}
}

func TestCountersAndStatusRoundtrip(t *testing.T) {
	var upstreamCalls int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		w.WriteHeader(200)
	})
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	sink := &fakeSink{}
	gw, _ := newTestGateway(t, up, func(c *Config) {
		c.AuditPath = auditPath
		c.SIEM = sink
		c.BurstThreshold = 1
		c.BurstWindow = 250 * time.Millisecond
	})

	// inspected (normal)
	req := httptest.NewRequest(http.MethodGet, "/ok", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}

	// blocked sqli
	req2 := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)

	// race burst on spend path (threshold 1 -> 2nd within window blocked)
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodPost, "/transfer", strings.NewReader(`{"amount":1}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "1.2.3.4:99"
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)
	}

	c := gw.Counters()
	if c.RequestsInspected <= 0 {
		t.Fatalf("requests_inspected=%d", c.RequestsInspected)
	}
	if c.ThreatsBlocked <= 0 {
		t.Fatalf("threats_blocked=%d", c.ThreatsBlocked)
	}
	if c.RaceBurstsBlocked <= 0 {
		t.Fatalf("race_bursts_blocked=%d", c.RaceBurstsBlocked)
	}
	if c.ActivePolicies != 8 {
		t.Fatalf("active_policies=%d", c.ActivePolicies)
	}

	// WriteStatus/ReadStatus roundtrip
	statusPath := filepath.Join(dir, "shield-status.json")
	st := Status{
		Running:   true,
		Listen:    "127.0.0.1:8443",
		Upstream:  "http://127.0.0.1:8080",
		UpdatedAt: time.Now().UTC(),
		Counters:  c,
	}
	if err := WriteStatus(statusPath, st); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadStatus(statusPath)
	if !ok {
		t.Fatalf("readstatus not ok")
	}
	if !got.Running || got.Listen != st.Listen || got.Upstream != st.Upstream {
		t.Fatalf("status mismatch: %+v", got)
	}
	if got.RequestsInspected != c.RequestsInspected || got.ThreatsBlocked != c.ThreatsBlocked || got.RaceBurstsBlocked != c.RaceBurstsBlocked || got.ActivePolicies != 8 {
		t.Fatalf("counters mismatch: %+v", got.Counters)
	}

	// missing
	if _, ok := ReadStatus(filepath.Join(dir, "missing.json")); ok {
		t.Fatalf("expected missing=false")
	}
	// corrupt
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadStatus(bad); ok {
		t.Fatalf("expected corrupt=false")
	}
}

func TestOversizedBodyBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1) })
	gw, _ := newTestGateway(t, up, func(c *Config) { c.MaxBodyBytes = 16 })

	req := httptest.NewRequest(http.MethodPost, "/big", strings.NewReader(strings.Repeat("a", 64)))
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("upstream called")
	}
}

func TestHeaderRedaction(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	sink := &fakeSink{}
	secret := "Bearer SUPERSECRET-123"
	gw, _ := newTestGateway(t, up, func(c *Config) { c.AuditPath = auditPath; c.SIEM = sink })

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req.Header.Set("Authorization", secret)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("SUPERSECRET-123")) || bytes.Contains(data, []byte(secret)) {
		t.Fatalf("audit contains secret: %s", string(data))
	}
	for _, ev := range sink.snapshot() {
		raw, _ := json.Marshal(ev)
		if bytes.Contains(raw, []byte("SUPERSECRET-123")) {
			t.Fatalf("siem event contains secret: %s", string(raw))
		}
	}
}

func TestXXEBlockedAndBenignXMLNotBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&called, 1); w.WriteHeader(200) })
	gw, _ := newTestGateway(t, up, nil)

	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(xxe))
	req.Header.Set("Content-Type", "application/xml")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("xxe status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "xxe") {
		t.Fatalf("body=%s", rec.Body.String())
	}

	benign := `<?xml version="1.0"?><note><to>User</to><body>Hello</body></note>`
	req2 := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(benign))
	req2.Header.Set("Content-Type", "application/xml")
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("benign xml blocked: %d body=%s", rec2.Code, rec2.Body.String())
	}
	if atomic.LoadInt32(&called) != 1 {
		t.Fatalf("upstream calls=%d", called)
	}
}

func TestForensicReceiptSignedAndChained(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	gw, _ := newTestGateway(t, up, func(c *Config) { c.ForensicKey = kp })

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req.RemoteAddr = "10.0.0.9:1234"
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}
	r1, ok := gw.LastReceipt()
	if !ok {
		t.Fatalf("missing receipt")
	}
	if r1.Version != "sift.shield.receipt/v1" || r1.Rule != "sqli" || r1.Mode != "inline" {
		t.Fatalf("receipt=%+v", r1)
	}
	if r1.Path != "/search" || r1.Client != "10.0.0.9" || r1.Method != "GET" {
		t.Fatalf("receipt=%+v", r1)
	}
	if r1.PayloadSHA256 == "" || r1.Hash == "" || r1.PrevHash != "" {
		t.Fatalf("receipt=%+v", r1)
	}
	if r1.Signature == "" || r1.PublicKey == "" {
		t.Fatalf("expected signature: %+v", r1)
	}
	sig, err := base64.StdEncoding.DecodeString(r1.Signature)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(r1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !attest.VerifySig(pub, []byte(r1.Hash), sig) {
		t.Fatalf("signature did not verify")
	}
	// second receipt chains prev hash
	req2 := httptest.NewRequest(http.MethodGet, "/search?q=2%20OR%202=2", nil)
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	r2, _ := gw.LastReceipt()
	if r2.PrevHash != r1.Hash {
		t.Fatalf("chain broken: prev=%s want %s", r2.PrevHash, r1.Hash)
	}
	all := gw.Receipts()
	if len(all) != 2 {
		t.Fatalf("len=%d", len(all))
	}
}

func TestReceiptRingCapped(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	gw, _ := newTestGateway(t, up, func(c *Config) { c.MaxForensicEvents = 3 })
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
	}
	all := gw.Receipts()
	if len(all) != 3 {
		t.Fatalf("len=%d", len(all))
	}
	// chain intact within retained window (oldest retained has prev of dropped one, but hash links hold)
	for i := 1; i < len(all); i++ {
		if all[i].PrevHash != all[i-1].Hash {
			t.Fatalf("chain break at %d", i)
		}
	}
}

func TestGluttonyAbsorbsWithoutUpstream(t *testing.T) {
	var upstreamCalls int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&upstreamCalls, 1); w.WriteHeader(200) })
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	gw, _ := newTestGateway(t, up, func(c *Config) { c.Gluttony = true; c.ForensicKey = kp })

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
		req.RemoteAddr = "9.9.9.9:1111"
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["status"] != "ok" {
			t.Fatalf("body=%v", body)
		}
		acct, _ := body["account"].(map[string]any)
		if acct["currency"] != "USD" || acct["id"] == "" {
			t.Fatalf("account=%v", acct)
		}
		rh := rec.Header().Get("X-Sift-Gluttony-Receipt")
		if rh == "" {
			t.Fatalf("missing receipt header")
		}
		last, ok := gw.LastReceipt()
		if !ok || last.Hash != rh {
			t.Fatalf("receipt mismatch header=%s last=%+v", rh, last)
		}
		// no leakage
		raw, _ := json.Marshal(body)
		if bytes.Contains(raw, []byte("SUPERSECRET")) {
			t.Fatalf("leaked secret")
		}
	}
	if atomic.LoadInt32(&upstreamCalls) != 0 {
		t.Fatalf("upstream called %d times", upstreamCalls)
	}
	c := gw.Counters()
	if c.AttacksSwallowed != 5 {
		t.Fatalf("swallowed=%d", c.AttacksSwallowed)
	}
	if c.UpstreamProtectedPct != 100 {
		t.Fatalf("pct=%v", c.UpstreamProtectedPct)
	}
	if c.ThreatsBlocked != 0 { // gluttony counts as swallowed, not blocked
		t.Fatalf("blocked=%d", c.ThreatsBlocked)
	}
	if gw.MaliciousForwarded() != 0 {
		t.Fatalf("forwarded=%d", gw.MaliciousForwarded())
	}
}

func TestMirrorNeverCallsUpstreamAndReturns202(t *testing.T) {
	var upstreamCalls int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&upstreamCalls, 1); w.WriteHeader(200) })
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{}
	dir := t.TempDir()
	gw, _ := newTestGateway(t, up, func(c *Config) {
		c.Mode = "mirror"
		c.ForensicKey = kp
		c.SIEM = sink
		c.AuditPath = filepath.Join(dir, "audit.jsonl")
		c.Workers = 2
		c.MirrorQueue = 64
	})

	// benign
	req := httptest.NewRequest(http.MethodPost, "/transfer", strings.NewReader(`{"amount":5}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ack map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack["status"] != "accepted" || ack["shield_id"] == "" {
		t.Fatalf("ack=%v", ack)
	}

	// attack
	req2 := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req2.RemoteAddr = "8.8.8.8:2222"
	rec2 := httptest.NewRecorder()
	start := time.Now()
	gw.ServeHTTP(rec2, req2)
	elapsed := time.Since(start)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("status=%d", rec2.Code)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("mirror response too slow: %v", elapsed)
	}

	// wait for async inspection
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := gw.LastReceipt(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	r1, ok := gw.LastReceipt()
	if !ok {
		t.Fatalf("expected receipt")
	}
	if r1.Mode != "mirror" || r1.Rule != "sqli" {
		t.Fatalf("receipt=%+v", r1)
	}
	sig, _ := base64.StdEncoding.DecodeString(r1.Signature)
	pub, _ := base64.StdEncoding.DecodeString(r1.PublicKey)
	if !attest.VerifySig(pub, []byte(r1.Hash), sig) {
		t.Fatalf("bad signature")
	}

	// banned fingerprint dropped immediately (still 202)
	req3 := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	req3.RemoteAddr = "8.8.8.8:3333"
	rec3 := httptest.NewRecorder()
	gw.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusAccepted {
		t.Fatalf("status=%d", rec3.Code)
	}

	if atomic.LoadInt32(&upstreamCalls) != 0 {
		t.Fatalf("mirror dialed upstream %d times", upstreamCalls)
	}
	_ = gw.Close()
}

func TestMirrorBanLRUBounded(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	gw, _ := newTestGateway(t, up, func(c *Config) {
		c.Mode = "mirror"
		c.BanCapacity = 2
		c.BanTTL = time.Hour
		c.Workers = 1
		c.MirrorQueue = 16
	})
	// Directly exercise ban logic.
	gw.ban("1.1.1.1")
	gw.ban("2.2.2.2")
	gw.ban("3.3.3.3") // evicts 1.1.1.1
	if gw.isBanned("1.1.1.1") {
		t.Fatalf("expected 1.1.1.1 evicted")
	}
	if !gw.isBanned("2.2.2.2") || !gw.isBanned("3.3.3.3") {
		t.Fatalf("expected 2 and 3 banned")
	}
}

func TestReceiptRedactionNoSecrets(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	sink := &fakeSink{}
	secret := "Bearer SUPERSECRET-999"
	gw, _ := newTestGateway(t, up, func(c *Config) { c.AuditPath = auditPath; c.SIEM = sink; c.Mode = "inline" })

	req := httptest.NewRequest(http.MethodPost, "/login?token=TOPSECRET", strings.NewReader(`{"password":"HIDDEN"}`))
	req.Header.Set("Authorization", secret)
	req.Header.Set("Content-Type", "application/json")
	// make it detected (sqli in body)
	req = httptest.NewRequest(http.MethodPost, "/login?token=TOPSECRET", strings.NewReader(`{"q":"1 OR 1=1","password":"HIDDEN"}`))
	req.Header.Set("Authorization", secret)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}
	r1, ok := gw.LastReceipt()
	if !ok {
		t.Fatal("no receipt")
	}
	raw, _ := json.Marshal(r1)
	for _, bad := range []string{"SUPERSECRET-999", "TOPSECRET", "HIDDEN", "password", "Authorization", "Bearer"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatalf("receipt leaked %q: %s", bad, string(raw))
		}
	}
	// audit/siem also clean
	data, _ := os.ReadFile(auditPath)
	if bytes.Contains(data, []byte("SUPERSECRET-999")) || bytes.Contains(data, []byte("TOPSECRET")) || bytes.Contains(data, []byte("HIDDEN")) {
		t.Fatalf("audit leaked: %s", string(data))
	}
	for _, ev := range sink.snapshot() {
		b, _ := json.Marshal(ev)
		if bytes.Contains(b, []byte("SUPERSECRET-999")) || bytes.Contains(b, []byte("TOPSECRET")) || bytes.Contains(b, []byte("HIDDEN")) {
			t.Fatalf("siem leaked: %s", string(b))
		}
	}
}

// TestGraphQLAliasBurstBlocked: one request carrying many aliases of the same
// field is the shape that brute-forces an OTP mutation past an HTTP rate
// limit; it is refused with 429 and never proxied.
func TestGraphQLAliasBurstBlocked(t *testing.T) {
	var called int32
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&called, 1)
		w.WriteHeader(200)
	})
	gw, _ := newTestGateway(t, up, nil)

	body := `{"query":"{` + strings.Repeat(`q:verifyOtp `, 16) + `}"}`
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("alias burst status=%d, want 429", rec.Code)
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatal("the alias burst reached the upstream")
	}

	// A small legitimate query passes through untouched.
	fine := `{"query":"{a:user b:account c:card}"}`
	req2 := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(fine))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	gw.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("benign query status=%d", rec2.Code)
	}
}

// TestResponseDLPRedacts: a response that leaks a PAN and a PINFL leaves the
// gateway masked, with an audit entry and a SIEM event that carry the kinds
// only - never the digits.
func TestResponseDLPRedacts(t *testing.T) {
	up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"card":"4111 1111 1111 1111","pinfl":"51234567890123","note":"ok"}`))
	})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	sink := &fakeSink{}
	gw, _ := newTestGateway(t, up, func(c *Config) { c.AuditPath = auditPath; c.SIEM = sink })

	req := httptest.NewRequest(http.MethodGet, "/api/customer/1", nil)
	req.RemoteAddr = "10.0.0.5:1111"
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	for _, raw := range []string{"4111111111111111", "4111 1111 1111 1111", "51234567890123"} {
		if strings.Contains(string(body), raw) {
			t.Fatalf("raw value %q left the gateway: %s", raw, body)
		}
	}
	if !strings.Contains(string(body), "4111 **** **** 1111") || !strings.Contains(string(body), "[PINFL REDACTED]") {
		t.Fatalf("body was not redacted: %s", body)
	}
	if got := res.Header.Get("X-Sift-DLP"); got != "redacted" {
		t.Fatalf("X-Sift-DLP = %q", got)
	}
	if c := gw.Counters(); c.DLPRedactions != 1 {
		t.Fatalf("dlp_redactions = %d", c.DLPRedactions)
	}
	if _, err := authz.Verify(auditPath); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("siem events = %d", len(events))
	}
	if kinds := events[0].Fields["kinds"]; kinds == "" || strings.Contains(kinds, "4111") {
		t.Fatalf("siem kinds = %q", kinds)
	}

	// A masked card in the response is not a leak: nothing is rewritten.
	up2 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"card":"4111 **** **** 1111"}`))
	})
	gw2, _ := newTestGateway(t, up2, nil)
	rec2 := httptest.NewRecorder()
	gw2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/c", nil))
	if rec2.Result().Header.Get("X-Sift-DLP") != "" {
		t.Fatal("a masked card was treated as a leak")
	}
	if rec2.Body.String() != `{"card":"4111 **** **** 1111"}` {
		t.Fatalf("masked body was rewritten: %q", rec2.Body.String())
	}
}
