package shield

// banwebhook_test.go - mirror-mode active enforcement: a detected and banned
// client produces a signed BLOCK_CLIENT payload for the edge webhook and a
// SOC alert, and the dispatch stays bounded.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/alerting"
	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

type capturedBan struct {
	body []byte
	sig  string
}

func TestMirrorBanDispatchesSignedEnforcement(t *testing.T) {
	posted := make(chan capturedBan, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		posted <- capturedBan{body: body, sig: r.Header.Get("X-Sift-Signature")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()

	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	gw, _ := newTestGateway(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("mirror mode dialed the upstream")
	}), func(c *Config) {
		c.Mode = "mirror"
		c.BanWebhook = hook.URL
		c.BanWebhookKey = kp
		c.BanTTL = 10 * time.Minute
	})

	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("mirror status = %d, want 202", rec.Code)
	}

	select {
	case got := <-posted:
		var p BanPayload
		if err := json.Unmarshal(got.body, &p); err != nil {
			t.Fatalf("payload is not JSON: %v", err)
		}
		if p.Version != banPayloadVersion || p.Action != banActionBlockClient {
			t.Fatalf("version/action = %q/%q", p.Version, p.Action)
		}
		if p.Client != "192.0.2.1" {
			t.Fatalf("client = %q, want the remote IP 192.0.2.1", p.Client)
		}
		if p.Rule != "sqli" {
			t.Fatalf("rule = %q, want sqli", p.Rule)
		}
		if p.TTLSeconds != 600 {
			t.Fatalf("ttl_seconds = %d, want 600", p.TTLSeconds)
		}
		if p.ReceiptID == "" {
			t.Fatal("receipt_id is empty: the payload must reference its forensic receipt")
		}
		sig, err := base64.StdEncoding.DecodeString(got.sig)
		if err != nil {
			t.Fatalf("X-Sift-Signature is not base64: %v", err)
		}
		if !attest.VerifySig(kp.Public, got.body, sig) {
			t.Fatal("X-Sift-Signature does not verify over the exact body")
		}
		if attest.VerifySig(kp.Public, append(append([]byte(nil), got.body...), ' '), sig) {
			t.Fatal("the signature verified over a tampered body")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the ban webhook was never called")
	}
}

func TestBanWebhookQueueIsBounded(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b := newBanWebhook(hook.URL, kp, 1)
	defer b.close()
	p := BanPayload{Version: banPayloadVersion, Action: banActionBlockClient, Client: "192.0.2.9", Rule: "sqli"}

	b.enqueue(p) // picked up by the worker (in flight)
	<-entered
	b.enqueue(p) // fills the single buffer slot
	if b.enqueue(p) {
		t.Fatal("enqueue accepted a payload into a full queue")
	}
	if b.dropped.Load() != 1 {
		t.Fatalf("dropped = %d, want 1", b.dropped.Load())
	}
	close(release)
}

type captureNotifier struct{ ch chan alerting.Event }

func (c captureNotifier) Name() string { return "capture" }
func (c captureNotifier) Notify(_ context.Context, e alerting.Event) error {
	c.ch <- e
	return nil
}

func TestMirrorBanEnqueuesSOCAlert(t *testing.T) {
	events := make(chan alerting.Event, 4)
	d := alerting.NewDispatcher(4, captureNotifier{ch: events})
	ctx, cancel := context.WithCancel(context.Background())
	alerting.Configure(d)
	d.Start(ctx)
	t.Cleanup(func() {
		alerting.Configure(nil)
		cancel()
	})

	gw, _ := newTestGateway(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func(c *Config) {
		c.Mode = "mirror"
	})
	req := httptest.NewRequest(http.MethodGet, "/search?q=1%20OR%201=1", nil)
	gw.ServeHTTP(httptest.NewRecorder(), req)

	select {
	case e := <-events:
		if e.Kind != alerting.KindShield {
			t.Fatalf("kind = %q, want %q", e.Kind, alerting.KindShield)
		}
		if e.Severity != alerting.SeverityCritical {
			t.Fatalf("severity = %q", e.Severity)
		}
		for _, k := range []string{"client", "rule", "receipt_id", "ttl_seconds", "action"} {
			if e.Fields[k] == "" {
				t.Errorf("alert field %q is missing", k)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the SOC alerting dispatcher never received the ban event")
	}
}

// TestBanWebhookDoesNotFollowRedirects proves a 307 from the configured
// endpoint cannot re-POST the signed ban payload to another host.
func TestBanWebhookDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Int64
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()

	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b := newBanWebhook(first.URL, kp, 1)
	defer b.close()
	b.enqueue(BanPayload{Version: banPayloadVersion, Action: banActionBlockClient, Client: "192.0.2.7", Rule: "sqli"})

	deadline := time.Now().Add(5 * time.Second)
	for b.failed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if b.failed.Load() != 1 {
		t.Fatalf("failed = %d, want 1 (the 307 is not a delivery)", b.failed.Load())
	}
	if redirected.Load() != 0 {
		t.Fatalf("the payload was re-POSTed to the redirect target %d times", redirected.Load())
	}
}

// TestBanWebhookCloseIsIdempotent: concurrent Close calls must not panic.
func TestBanWebhookCloseIsIdempotent(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b := newBanWebhook("http://127.0.0.1:1", kp, 1)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); b.close() }()
	}
	wg.Wait()
}
