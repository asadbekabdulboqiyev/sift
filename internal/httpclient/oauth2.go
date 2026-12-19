package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type oauth2Transport struct {
	base        http.RoundTripper
	refreshHTTP *http.Client

	mu           sync.Mutex
	accessToken  string
	refreshToken string
	tokenURL     string
	clientID     string
	clientSecret string
	scopes       []string
	extra        map[string]string

	// refreshMu ensures only one refresh is in flight at a time (single-flight).
	refreshMu sync.Mutex
}

func newOAuth2Transport(base http.RoundTripper, cfg OAuth2Config, timeout time.Duration) (*oauth2Transport, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	refreshHTTP := cfg.HTTPClient
	if refreshHTTP == nil {
		// Refresh through the same transport as every other request, so the
		// mTLS client certificate and the DialContext guard (air-gap rule +
		// circuit breaker) apply to the token endpoint exactly as they do to
		// the target.
		refreshHTTP = &http.Client{Timeout: timeout, Transport: base}
	}
	// Defensive copy of mutable fields.
	extra := make(map[string]string, len(cfg.Extra))
	for k, v := range cfg.Extra {
		extra[k] = v
	}
	scopes := append([]string(nil), cfg.Scopes...)

	return &oauth2Transport{
		base:         base,
		refreshHTTP:  refreshHTTP,
		accessToken:  cfg.AccessToken,
		refreshToken: cfg.RefreshToken,
		tokenURL:     cfg.TokenURL,
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		scopes:       scopes,
		extra:        extra,
	}, nil
}

func (t *oauth2Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.attempt(req)
	if err != nil {
		return nil, err
	}
	// Refresh and replay on 401, bounded: an endpoint that keeps answering
	// 401 must not turn into an infinite refresh loop.
	for attempt := 0; attempt < 2 && resp.StatusCode == http.StatusUnauthorized; attempt++ {
		next, retried, err := t.refreshAndReplay(req, resp)
		if err != nil {
			return nil, err
		}
		resp = next
		if !retried {
			break
		}
	}
	return resp, nil
}

// attempt sends req with the current access token.
func (t *oauth2Transport) attempt(req *http.Request) (*http.Response, error) {
	r := cloneRequest(req)
	if err := resetBody(r); err != nil {
		r = cloneRequest(req)
	}
	t.applyAuth(r)
	return t.base.RoundTrip(r)
}

// refreshAndReplay consumes a 401 response, refreshes the token and replays
// the request once. retried is false when the request is not replayable, has
// no refresh token, or the refresh failed; in every such case the original
// response is returned unchanged (no invented token).
func (t *oauth2Transport) refreshAndReplay(req *http.Request, resp *http.Response) (*http.Response, bool, error) {
	if !isReplayable(req) || t.getRefreshToken() == "" {
		return resp, false, nil
	}
	// Buffer the 401 body so it survives the refresh attempt.
	originalBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(originalBody))

	staleAccess := t.getAccessToken()
	if _, err := t.refreshOnce(req.Context(), staleAccess); err != nil {
		return resp, false, nil
	}
	retry := cloneRequest(req)
	if err := resetBody(retry); err != nil {
		return unauthorizedResponse(req), false, nil
	}
	t.applyAuth(retry)
	next, err := t.base.RoundTrip(retry)
	if err != nil {
		return nil, false, err
	}
	return next, true, nil
}

// unauthorizedResponse is the fail-closed answer when a 401 response cannot
// be replayed: a synthetic 401 for the original request, with no token and no
// body, instead of retrying with a half-built request.
func unauthorizedResponse(req *http.Request) *http.Response {
	return &http.Response{
		Status:     "401 Unauthorized",
		StatusCode: http.StatusUnauthorized,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}
}

func (t *oauth2Transport) applyAuth(req *http.Request) {
	token := t.getAccessToken()
	if token == "" {
		return
	}
	req.Header.Set("Authorization", bearerHeaderValue(token))
}

func (t *oauth2Transport) getAccessToken() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.accessToken
}

func (t *oauth2Transport) getRefreshToken() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refreshToken
}

// refreshOnce performs a single-flight refresh. If another goroutine already
// refreshed the token (access token changed since the observed stale value),
// it returns (true, nil) without making a network call.
func (t *oauth2Transport) refreshOnce(ctx context.Context, staleAccessToken string) (bool, error) {
	t.refreshMu.Lock()
	defer t.refreshMu.Unlock()

	// If token changed while we waited for the single-flight lock, another
	// goroutine refreshed it already.
	t.mu.Lock()
	currentAccess := t.accessToken
	currentRefresh := t.refreshToken
	t.mu.Unlock()
	if currentAccess != "" && currentAccess != staleAccessToken {
		return true, nil
	}
	if currentRefresh == "" {
		return false, errors.New("httpclient: no refresh token available")
	}

	access, refresh, err := t.doRefresh(ctx, currentRefresh)
	if err != nil {
		return false, err
	}

	t.mu.Lock()
	t.accessToken = access
	// Persist rotated refresh token when provided; otherwise keep existing.
	if refresh != "" {
		t.refreshToken = refresh
	}
	t.mu.Unlock()
	return true, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	// Error fields (OAuth2 error response). We never expose them if they contain
	// secrets; we only use error code for a generic message.
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (t *oauth2Transport) doRefresh(ctx context.Context, refreshToken string) (string, string, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if t.clientID != "" {
		form.Set("client_id", t.clientID)
	}
	if t.clientSecret != "" {
		form.Set("client_secret", t.clientSecret)
	}
	if len(t.scopes) > 0 {
		form.Set("scope", strings.Join(t.scopes, " "))
	}
	for k, v := range t.extra {
		// Do not allow overriding critical fields.
		if k == "grant_type" || k == "refresh_token" {
			continue
		}
		form.Set(k, v)
	}

	req, err := http.NewRequestWithContext(ensureContext(ctx), http.MethodPost, t.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", fmt.Errorf("httpclient: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := t.refreshHTTP.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("httpclient: refresh token request to %s failed: %w", sanitizeURL(t.tokenURL), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", fmt.Errorf("httpclient: read refresh response from %s: %w", sanitizeURL(t.tokenURL), err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Do not include body (may contain token/secret echoes). Generic error only.
		return "", "", fmt.Errorf("httpclient: refresh token request to %s failed with status %d", sanitizeURL(t.tokenURL), resp.StatusCode)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", "", fmt.Errorf("httpclient: decode refresh response from %s: %w", sanitizeURL(t.tokenURL), err)
	}
	if tr.AccessToken == "" {
		// OAuth error without access token.
		if tr.Error != "" {
			return "", "", fmt.Errorf("httpclient: refresh token request to %s returned oauth error %q", sanitizeURL(t.tokenURL), tr.Error)
		}
		return "", "", fmt.Errorf("httpclient: refresh token request to %s returned no access_token", sanitizeURL(t.tokenURL))
	}
	// Never return/log token values; just return them to caller for storage.
	return tr.AccessToken, tr.RefreshToken, nil
}
