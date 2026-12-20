package alerting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignKnownAnswer(t *testing.T) {
	secret := []byte("secret")
	timestamp := "1700000000"
	body := []byte(`{"kind":"drift"}`)

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp + "."))
	_, _ = mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))

	if got := Sign(secret, timestamp, body); got != want {
		t.Fatalf("Sign() = %q, want independently computed %q", got, want)
	}
	const fixed = "95c2247a249921c54a8eeebb41360862f5caaaf1c852a9cee4cae127811588ca"
	if got := Sign(secret, timestamp, body); got != fixed {
		t.Fatalf("Sign() = %q, want fixed vector %q", got, fixed)
	}
	if got := Sign([]byte("tampered"), timestamp, body); got == fixed {
		t.Fatal("a different secret produced the same signature")
	}
}

// webhookResult is sent from the httptest handler back to the test goroutine.
type webhookResult struct {
	method      string
	contentType string
	eventHeader string
	timestamp   string
	version     string
	signature   string
	signatureOK bool
	evilHeader  string
	event       Event
	body        []byte
}

// signatureServer verifies the HMAC from the headers and raw body, then
// reports what it saw. It usedSecret is deliberately separate from the
// notifier's secret so a tampered-secret test can reuse it.
func signatureServer(t *testing.T, usedSecret []byte) (*httptest.Server, <-chan webhookResult) {
	t.Helper()
	results := make(chan webhookResult, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		res := webhookResult{
			method:      r.Method,
			contentType: r.Header.Get("Content-Type"),
			eventHeader: r.Header.Get("X-Sift-Event"),
			timestamp:   r.Header.Get("X-Sift-Timestamp"),
			version:     r.Header.Get("X-Sift-Signature-Version"),
			signature:   r.Header.Get("X-Sift-Signature"),
			evilHeader:  r.Header.Get("X-Evil"),
			body:        raw,
		}
		res.signatureOK = strings.HasPrefix(res.signature, "sha256=") &&
			Sign(usedSecret, res.timestamp, raw) == strings.TrimPrefix(res.signature, "sha256=")
		if err := json.Unmarshal(raw, &res.event); err != nil {
			http.Error(w, "decode event", http.StatusBadRequest)
			return
		}
		if !res.signatureOK {
			http.Error(w, "bad signature", http.StatusBadRequest)
			return
		}
		results <- res
		w.WriteHeader(http.StatusNoContent)
	}))
	return srv, results
}

func TestWebhookNotifierSignsAndRoundTrips(t *testing.T) {
	secret := []byte("air-gap-secret")
	srv, results := signatureServer(t, secret)
	defer srv.Close()

	n, err := NewWebhookNotifier(WebhookConfig{URL: srv.URL, Secret: secret})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	if n.Name() != "webhook" {
		t.Fatalf("Name() = %q, want webhook", n.Name())
	}
	ev := Event{
		Kind:     KindDrift,
		Severity: SeverityCritical,
		Title:    "checksum changed",
		Message:  "baseline no longer matches",
		At:       time.Date(2026, 12, 19, 10, 11, 12, 0, time.UTC),
		Fields:   map[string]string{"file": "/etc/sift.conf", "node": "edge-1"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.Notify(ctx, ev); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	var res webhookResult
	select {
	case res = <-results:
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
	if !res.signatureOK {
		t.Fatal("receiver could not verify the signature")
	}
	if res.method != http.MethodPost || res.contentType != "application/json" {
		t.Fatalf("method/content-type = %q/%q", res.method, res.contentType)
	}
	if res.version != "v1" || res.eventHeader != KindDrift {
		t.Fatalf("headers: version=%q event=%q", res.version, res.eventHeader)
	}
	if _, err := strconv.ParseInt(res.timestamp, 10, 64); err != nil {
		t.Fatalf("X-Sift-Timestamp %q is not unix seconds: %v", res.timestamp, err)
	}
	if res.event.Kind != ev.Kind || res.event.Severity != ev.Severity ||
		res.event.Title != ev.Title || res.event.Message != ev.Message ||
		!res.event.At.Equal(ev.At) || res.event.Fields["file"] != "/etc/sift.conf" ||
		res.event.Fields["node"] != "edge-1" {
		t.Fatalf("JSON round trip mismatch: %+v", res.event)
	}
	var decoded Event
	if err := json.Unmarshal(res.body, &decoded); err != nil {
		t.Fatalf("raw body is not an Event: %v", err)
	}
	if decoded.Title != ev.Title {
		t.Fatalf("raw body title = %q, want %q", decoded.Title, ev.Title)
	}
}

func TestWebhookNotifierReportsServerErrorWithBoundedBody(t *testing.T) {
	longBody := strings.Repeat("x", 300) + "TAIL_MARKER"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, longBody)
	}))
	defer srv.Close()
	n, err := NewWebhookNotifier(WebhookConfig{URL: srv.URL, Secret: []byte("s")})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	err = n.Notify(context.Background(), Event{Kind: KindCircuit, Title: "open"})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("Notify error = %v, want an error containing status 500", err)
	}
	if strings.Contains(err.Error(), "TAIL_MARKER") {
		t.Fatal("error included more than 256 bytes of the response body")
	}
}

func TestWebhookNotifierRejectsTamperedSecret(t *testing.T) {
	srv, _ := signatureServer(t, []byte("receiver-secret"))
	defer srv.Close()
	n, err := NewWebhookNotifier(WebhookConfig{URL: srv.URL, Secret: []byte("attacker-secret")})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	err = n.Notify(context.Background(), Event{Kind: KindQuorum, Title: "revoked"})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("Notify error = %v, want signature rejection with status 400", err)
	}
}

func TestWebhookHeaderInjectionIsSanitized(t *testing.T) {
	secret := []byte("secret")
	srv, results := signatureServer(t, secret)
	defer srv.Close()
	n, err := NewWebhookNotifier(WebhookConfig{URL: srv.URL, Secret: secret})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	ev := Event{Kind: "drift\r\nX-Evil: injected", Severity: SeverityWarning, Title: "config"}
	if err := n.Notify(context.Background(), ev); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	select {
	case res := <-results:
		if res.evilHeader != "" {
			t.Fatalf("injected X-Evil header reached the receiver: %q", res.evilHeader)
		}
		if res.eventHeader != "driftX-Evil: injected" {
			t.Fatalf("X-Sift-Event = %q, want sanitized value", res.eventHeader)
		}
		if !res.signatureOK {
			t.Fatal("receiver rejected the signature")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestWebhookConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  WebhookConfig
	}{
		{"empty URL", WebhookConfig{Secret: []byte("s")}},
		{"relative URL", WebhookConfig{URL: "/hook", Secret: []byte("s")}},
		{"bad scheme", WebhookConfig{URL: "ftp://example.com/hook", Secret: []byte("s")}},
		{"empty secret", WebhookConfig{URL: "http://127.0.0.1/hook"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, err := NewWebhookNotifier(tc.cfg)
			if n != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewWebhookNotifier = (%v, %v), want ErrInvalidConfig", n, err)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "alerting:") {
				t.Fatalf("error %q is not prefixed with alerting:", err)
			}
		})
	}
}

// TestWebhookDoesNotFollowRedirects proves a 307 cannot re-POST the alert.
func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	var reached int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&reached, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	n, err := NewWebhookNotifier(WebhookConfig{URL: first.URL, Secret: []byte("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Notify(context.Background(), Event{Kind: KindShield, Title: "t", Message: "m"}); err == nil {
		t.Fatal("a 307 was treated as a delivery")
	}
	if atomic.LoadInt32(&reached) != 0 {
		t.Fatal("the alert was re-POSTed to the redirect target")
	}
}
