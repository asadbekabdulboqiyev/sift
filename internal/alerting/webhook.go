package alerting

// webhook.go — HMAC-signed JSON webhook delivery over net/http. The wire
// contract is stable and independently verifiable by any receiver: the
// signature covers "<unix seconds>.<raw JSON body>" with HMAC-SHA256.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxErrorBody bounds how much of a failed response is included in an error.
const maxErrorBody = 256

// WebhookConfig configures a WebhookNotifier. URL must be an absolute
// http(s) URL and Secret must be non-empty.
type WebhookConfig struct {
	// URL is the absolute http(s) endpoint. Required.
	URL string
	// Secret is the HMAC key; a copy is kept. Required.
	Secret []byte
	// Timeout bounds the POST when the context does not expire first.
	// Defaults to 10s.
	Timeout time.Duration
	// Client overrides the HTTP client. When nil, a client with Timeout is
	// used. A supplied client is never mutated.
	Client *http.Client
}

// WebhookNotifier delivers events as signed JSON POSTs. It is safe for
// concurrent use.
type WebhookNotifier struct {
	url     string
	secret  []byte
	client  *http.Client
	timeout time.Duration
}

// NewWebhookNotifier validates cfg and builds a WebhookNotifier. It returns
// an error wrapping ErrInvalidConfig for an empty or non-absolute URL, a
// non-http scheme, or an empty secret. The secret is copied.
func NewWebhookNotifier(cfg WebhookConfig) (*WebhookNotifier, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, fmt.Errorf("%w: webhook requires a URL", ErrInvalidConfig)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%w: webhook URL %q is not an absolute http(s) URL", ErrInvalidConfig, cfg.URL)
	}
	if len(cfg.Secret) == 0 {
		return nil, fmt.Errorf("%w: webhook requires a secret", ErrInvalidConfig)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultNotifierTimeout
	}
	client := cfg.Client
	if client == nil {
		// No redirects: a 307/308 would re-POST the signed alert to a host
		// the operator never configured.
		client = &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return &WebhookNotifier{
		url:     u.String(),
		secret:  append([]byte(nil), cfg.Secret...),
		client:  client,
		timeout: timeout,
	}, nil
}

// Name returns "webhook".
func (n *WebhookNotifier) Name() string { return "webhook" }

// Notify POSTs the JSON-encoded event with the signature headers. Non-2xx
// replies become errors carrying the status code and at most 256 bytes of the
// response body; the body is always closed.
func (n *WebhookNotifier) Notify(ctx context.Context, e Event) error {
	if n == nil {
		return errors.New("alerting: webhook: nil notifier")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("alerting: webhook: %w", err)
	}
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("alerting: webhook: encode event: %w", err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	signature := Sign(n.secret, ts, body)

	dctx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("alerting: webhook: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sift-Event", sanitizeHeader(e.Kind))
	req.Header.Set("X-Sift-Timestamp", ts)
	req.Header.Set("X-Sift-Signature-Version", "v1")
	req.Header.Set("X-Sift-Signature", "sha256="+signature)

	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("alerting: webhook: post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return fmt.Errorf("alerting: webhook: status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// Sign returns the lowercase hex HMAC-SHA256 of timestamp + "." + body using
// secret. Receivers can recompute it from the raw request body and the
// X-Sift-Timestamp header without importing this package. The returned digest
// has no "sha256=" prefix; Notify adds that prefix in the header.
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
