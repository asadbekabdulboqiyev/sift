// banwebhook.go - active enforcement ban dispatch.
//
// In mirror mode shield never dials the upstream, so a ban only takes effect
// inside shield itself. An operator can hand the ban to the edge (Nginx,
// Envoy, a WAF) by configuring --ban-webhook: every newly banned client is
// posted there as a signed BLOCK_CLIENT payload, and the same event is
// enqueued to internal/alerting for the SOC. Delivery is asynchronous and
// bounded: a slow or dead webhook can never slow the 202 response or grow
// memory without limit.
package shield

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

const (
	banPayloadVersion      = "sift.shield.ban/v1"
	banActionBlockClient   = "BLOCK_CLIENT"
	defaultBanWebhookQueue = 256
	banWebhookTimeout      = 3 * time.Second
	banWebhookCloseWait    = 2 * time.Second
)

// BanPayload is the active-enforcement message sent to --ban-webhook. It is
// the machine-readable half of a ban: what to block, why, for how long, and
// which forensic receipt proves it. It carries no headers, bodies or secrets.
type BanPayload struct {
	Version    string    `json:"version"`
	Action     string    `json:"action"`
	Client     string    `json:"client"`
	Rule       string    `json:"rule"`
	TTLSeconds int       `json:"ttl_seconds"`
	ReceiptID  string    `json:"receipt_id"`
	IssuedAt   time.Time `json:"issued_at"`
}

// sign returns the canonical JSON body and the base64 Ed25519 signature that
// travels in the X-Sift-Signature header. The edge verifies it with the
// pinned public key before enforcing anything.
func (p BanPayload) sign(kp *attest.Keypair) (body []byte, signature string, err error) {
	body, err = json.Marshal(p)
	if err != nil {
		return nil, "", fmt.Errorf("shield: marshal ban payload: %w", err)
	}
	sig, err := attest.Sign(kp, body)
	if err != nil {
		return nil, "", fmt.Errorf("shield: sign ban payload: %w", err)
	}
	return body, base64.StdEncoding.EncodeToString(sig), nil
}

// banWebhook is the bounded, asynchronous ban dispatcher.
type banWebhook struct {
	url      string
	key      *attest.Keypair
	client   *http.Client
	ch       chan BanPayload
	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	delivered atomic.Int64
	failed    atomic.Int64
	dropped   atomic.Int64
}

func newBanWebhook(url string, key *attest.Keypair, queue int) *banWebhook {
	if queue <= 0 {
		queue = defaultBanWebhookQueue
	}
	b := &banWebhook{
		url: url,
		key: key,
		// No redirects: a 307/308 would re-POST the signed payload (and its
		// ban decision) to a host the operator never configured.
		client: &http.Client{Timeout: banWebhookTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		ch:   make(chan BanPayload, queue),
		stop: make(chan struct{}),
	}
	b.wg.Add(1)
	go b.worker()
	return b
}

// enqueue never blocks: when the queue is full the ban is counted as dropped
// (the in-process ban and the SOC alert still happened).
func (b *banWebhook) enqueue(p BanPayload) bool {
	select {
	case b.ch <- p:
		return true
	default:
		b.dropped.Add(1)
		return false
	}
}

func (b *banWebhook) worker() {
	defer b.wg.Done()
	for {
		select {
		case <-b.stop:
			return
		case p := <-b.ch:
			if err := b.post(p); err != nil {
				b.failed.Add(1)
				continue
			}
			b.delivered.Add(1)
		}
	}
}

func (b *banWebhook) post(p BanPayload) error {
	body, sig, err := p.sign(b.key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, b.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sift-Signature", sig)
	res, err := b.client.Do(req) // #nosec G704 -- webhook URL is operator-configured.
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("shield: ban webhook returned %s", res.Status)
	}
	return nil
}

func (b *banWebhook) close() {
	// Idempotent and concurrent-safe: Gateway.Close may race with another
	// Close (test cleanup, shutdown paths), and a double close would panic.
	b.stopOnce.Do(func() { close(b.stop) })
	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(banWebhookCloseWait):
	}
}
