package auth

// Authentication support for authenticated scanning. It lets the scanner
// operate behind a login wall (form sessions, raw cookies, or static headers)
// where most real-world vulnerabilities live.
//
// Security notes:
//   - credentials are never logged;
//   - error messages never contain passwords, cookies, or header values.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/guardproxy"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/browser"
)

// AuthType selects how a scan session authenticates against a target.
//
//nolint:revive // reason: renaming exported identifier would break the public API
type AuthType int

// AuthNone and the following values enumerate the supported authentication modes.
const (
	AuthNone    AuthType = iota // no authentication
	AuthForm                    // POST credentials to a login URL, keep session cookies
	AuthCookie                  // inject a raw Cookie header on every request (static override)
	AuthHeader                  // inject a static header (e.g. Authorization: Bearer x)
	AuthBrowser                 // headless Chromium: OAuth / deep login flows in browser
)

// String returns a stable, human-readable name for the auth type.
func (t AuthType) String() string {
	switch t {
	case AuthForm:
		return "form"
	case AuthCookie:
		return "cookie"
	case AuthHeader:
		return "header"
	case AuthBrowser:
		return "browser"
	default:
		return "none"
	}
}

// AuthConfig describes how to authenticate against a target application.
//
//nolint:revive // reason: renaming exported identifier would break the public API
type AuthConfig struct {
	Type          AuthType          `json:"type"`
	LoginURL      string            `json:"login_url,omitempty"`      // form POST target
	UsernameField string            `json:"username_field,omitempty"` // default "username"
	PasswordField string            `json:"password_field,omitempty"` // default "password"
	Username      string            `json:"username,omitempty"`
	Password      string            `json:"password,omitempty"`
	SuccessMatch  string            `json:"success_match,omitempty"` // substring in body after login (optional)
	FailureMatch  string            `json:"failure_match,omitempty"` // substring meaning login failed (optional)
	ExtraFields   map[string]string `json:"extra_fields,omitempty"`  // hidden fields (csrf token name->value)
	Cookie        string            `json:"cookie,omitempty"`        // AuthCookie: "k1=v1; k2=v2"
	HeaderName    string            `json:"header_name,omitempty"`   // AuthHeader
	HeaderValue   string            `json:"header_value,omitempty"`
	// BrowserAuth fields (AuthBrowser): browser-based login flow fields
	BrowserSelectors map[string]string `json:"browser_selectors,omitempty"` // username_selector, password_selector, submit_selector (CSS)
	BrowserWaitURL   string            `json:"browser_wait_url,omitempty"`  // URL keyword to wait for after login
	// DialControl is the scan gate's dial-time class decision. AuthBrowser
	// passes it to browser.WithDialControl so Chromium's independent network
	// stack is constrained by the same gate as every Go-side request. It is a
	// runtime-only hook and is never serialized with the config.
	DialControl func(network, address string, c syscall.RawConn) error `json:"-"`
}

// authRetryKey marks requests that have already been retried after a
// re-login, so a persistent 401/403 can never trigger an infinite loop.
type authRetryKey struct{}

const (
	defaultAuthTimeout = 15 * time.Second

	// maxAuthResponseRead caps how much of a login response body is inspected.
	maxAuthResponseRead = 4 << 20 // 4 MiB

	// browserUserAgent mimics a common desktop browser for login POSTs; some
	// applications reject non-browser user agents outright.
	browserUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

	maxLoginRedirects = 10
)

// AuthSession holds an authenticated HTTP client used by the scanner to send
// requests on behalf of a logged-in principal.
//
// A session is safe for concurrent use by multiple goroutines.
//
//nolint:revive // reason: renaming exported identifier would break the public API
type AuthSession struct {
	cfg        AuthConfig
	client     *http.Client // public client: redirects, timeout, injection layers
	authClient *http.Client // private client used only for login/refresh calls
	jar        http.CookieJar

	mu      sync.Mutex // serializes login/refresh and guards ok/closers
	ok      bool
	closers []io.Closer // guard-proxy listeners owned by controlled clients
}

// Close stops every guard proxy created for this session's controlled clients.
// It is idempotent and safe to call on error paths; the helper's finalizer is a
// backstop for callers with no teardown seam.
func (s *AuthSession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	closers := s.closers
	s.closers = nil
	s.mu.Unlock()
	var firstErr error
	for _, c := range closers {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *AuthSession) addCloser(c io.Closer) {
	if c == nil {
		return
	}
	s.mu.Lock()
	s.closers = append(s.closers, c)
	s.mu.Unlock()
}

// NewAuthSession validates cfg, performs the initial login when required and
// returns a ready-to-use session.
//
// For form authentication a failed login yields both a non-nil session (with
// OK() == false, usable for diagnostics) and a non-nil error describing why
// the login failed. For configuration problems only the error is meaningful
// and nil is returned as the session.
func NewAuthSession(cfg AuthConfig, timeout time.Duration) (*AuthSession, error) {
	if timeout <= 0 {
		timeout = defaultAuthTimeout
	}
	s := &AuthSession{cfg: cfg}

	switch cfg.Type {
	case AuthNone:
		s.ok = true

	case AuthForm:
		loginURL, err := url.Parse(strings.TrimSpace(cfg.LoginURL))
		if err != nil || loginURL.Scheme == "" || loginURL.Host == "" {
			return nil, errors.New("auth: login_url must be an absolute http(s) URL")
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, fmt.Errorf("auth: create cookie jar: %w", err)
		}
		s.jar = jar

	case AuthCookie:
		if strings.TrimSpace(cfg.Cookie) == "" {
			return nil, errors.New("auth: cookie must not be empty for cookie authentication")
		}
		s.ok = true

	case AuthHeader:
		if strings.TrimSpace(cfg.HeaderName) == "" || strings.TrimSpace(cfg.HeaderValue) == "" {
			return nil, errors.New("auth: header_name and header_value are required for header authentication")
		}
		s.ok = true

	case AuthBrowser:
		// Browser auth — LoginURL, Username, Password are required
		if strings.TrimSpace(cfg.LoginURL) == "" {
			return nil, errors.New("auth: login_url is required for browser authentication")
		}
		if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
			return nil, errors.New("auth: username and password are required for browser authentication")
		}
		// The browser login is an explicit step (Login/Refresh), not a side
		// effect of construction: launching Chromium here makes config
		// validation unusable in environments without a browser. The jar must
		// exist now so those cookies can reach the public HTTP client later.
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, fmt.Errorf("auth: create browser cookie jar: %w", err)
		}
		s.jar = jar
		s.ok = false

	default:
		return nil, fmt.Errorf("auth: unsupported auth type %d", int(cfg.Type))
	}

	// Transport chain for the public client: static credential injection is
	// applied first, then the transparent re-authentication layer.
	rt := http.DefaultTransport
	switch cfg.Type {
	case AuthHeader:
		rt = &headerInjector{
			base:  rt,
			name:  http.CanonicalHeaderKey(strings.TrimSpace(cfg.HeaderName)),
			value: cfg.HeaderValue,
		}
	case AuthCookie:
		rt = &cookieInjector{base: rt, cookie: cfg.Cookie}
	case AuthForm:
		rt = &reauthTransport{session: s, base: rt}
	}

	s.client = &http.Client{
		Transport: rt,
		Jar:       s.jar, // nil unless form authentication
		Timeout:   timeout,
		// Credential guard: the injected header/cookie (and any jar cookies
		// on redirects) must never hop to a foreign host or to a different
		// scheme. A redirect that leaves the original origin - including an
		// HTTPS -> HTTP downgrade on the same host - surfaces the redirect
		// response instead of re-issuing the request with credentials.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxLoginRedirects {
				return errors.New("auth: stopped after 10 redirects")
			}
			if !redirectStaysOnOrigin(req, via) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	// The login client bypasses the re-auth transport on purpose: a failing
	// refresh must never recurse into another refresh. Redirects are capped
	// and pinned to the login origin so hostile targets cannot exfiltrate
	// credentials or spin us in circles.
	s.authClient = &http.Client{
		Jar:     s.jar,
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxLoginRedirects {
				return errors.New("auth: stopped after 10 redirects during login")
			}
			if !redirectStaysOnOrigin(req, via) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	// The login POST is real egress too. Without this hook a rebind of the
	// operator-configured login host would bypass the same gate every other
	// scanner request obeys.
	if cfg.DialControl != nil {
		tr, closer := controlledTransport(timeout, cfg.DialControl)
		s.authClient.Transport = tr
		s.addCloser(closer)
	}

	if cfg.Type == AuthForm {
		s.mu.Lock()
		err := s.loginLocked()
		s.mu.Unlock()
		if err != nil {
			// Hand back the half-initialized session alongside the error so
			// callers can inspect Type()/OK(); ok stays false.
			return s, err
		}
	}
	return s, nil
}

// Client returns the HTTP client that carries the authenticated session:
// cookies via the jar (form mode) or injected headers (cookie/header modes).
// The client follows redirects and applies the configured timeout.
func (s *AuthSession) Client() *http.Client { return s.client }

// redirectStaysOnOrigin reports whether a redirect may be followed without
// risking the session's credentials. Scheme is part of the origin: an
// HTTPS -> HTTP redirect to the *same* host still downgrades the request to
// plaintext, where headerInjector/cookieInjector and the cookie jar replay
// what was sent over TLS. Both clients use this check so they cannot drift.
func redirectStaysOnOrigin(req *http.Request, via []*http.Request) bool {
	if len(via) == 0 {
		return true
	}
	first := via[0].URL
	return req.URL.Scheme == first.Scheme && req.URL.Host == first.Host
}

// controlledTransport builds a transport whose socket dial is authorized by
// control. Shared by the login client and by ClientWithDialControl so the two
// cannot drift on proxy/timeout/keepalive settings. The returned closer owns
// the local guard proxy; the caller must keep it alive with its session.
func controlledTransport(timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (*http.Transport, io.Closer) {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: control}).DialContext,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
	}
	guarded, closer, err := guardproxy.WrapTransport(tr, control)
	if err != nil {
		// Defense in depth: never leave a controlled client uncontrolled.
		tr.Proxy = authz.ProxyWithControl(http.ProxyFromEnvironment, control)
		return tr, nil
	}
	return guarded, closer
}

// ClientWithDialControl returns a copy of the authenticated client whose
// transport dials only through control. The credential injection layer is
// rebuilt on top of the controlled transport so authentication survives:
// callers that would otherwise swap in this client must not silently drop the
// Guard's DNS-rebind/SSRF check.
func (s *AuthSession) ClientWithDialControl(control func(network, address string, c syscall.RawConn) error) *http.Client {
	if control == nil || s.client == nil {
		return s.client
	}
	clone := *s.client
	baseRT, closer := controlledTransport(s.client.Timeout, control)
	s.addCloser(closer)
	var rt http.RoundTripper = baseRT
	switch s.cfg.Type {
	case AuthHeader:
		rt = &headerInjector{base: rt, name: http.CanonicalHeaderKey(strings.TrimSpace(s.cfg.HeaderName)), value: s.cfg.HeaderValue}
	case AuthCookie:
		rt = &cookieInjector{base: rt, cookie: s.cfg.Cookie}
	case AuthForm:
		rt = &reauthTransport{session: s, base: rt}
	}
	clone.Transport = rt
	return &clone
}

// OK reports whether the session is verified: after a successful form login
// it is true; for other modes it reflects config validity.
func (s *AuthSession) OK() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ok
}

// Type returns the configured authentication type.
func (s *AuthSession) Type() AuthType { return s.cfg.Type }

// Login performs the interactive authentication step for the modes that need
// it. Form login also runs in the constructor; browser login cannot (it would
// launch Chromium during config validation), so its callers must invoke this
// explicitly. Cookie/header/none modes are a no-op.
func (s *AuthSession) Login() error {
	if s.cfg.Type != AuthForm && s.cfg.Type != AuthBrowser {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loginLocked()
}

// Refresh re-establishes the session. It shares Login's dispatch so browser
// sessions can re-authenticate on expiry just like form sessions.
func (s *AuthSession) Refresh() error {
	return s.Login()
}

// loginLocked performs the credential POST and verifies the outcome.
// Callers must hold s.mu. The error never contains credentials.
func (s *AuthSession) loginLocked() error {
	if s.cfg.Type == AuthBrowser {
		return s.loginBrowserLocked()
	}
	form := url.Values{}
	form.Set(orDefault(s.cfg.UsernameField, "username"), s.cfg.Username)
	form.Set(orDefault(s.cfg.PasswordField, "password"), s.cfg.Password)
	for _, k := range sortedKeys(s.cfg.ExtraFields) { // sorted: deterministic bodies
		form.Set(k, s.cfg.ExtraFields[k])
	}

	req, err := http.NewRequest(http.MethodPost, s.cfg.LoginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("auth: build login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := s.authClient.Do(req)
	if err != nil {
		return fmt.Errorf("auth: login request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseRead))
	if err != nil {
		return fmt.Errorf("auth: read login response: %w", err)
	}
	bodyText := string(body)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		s.ok = false
		return fmt.Errorf("auth: login rejected with HTTP %d", resp.StatusCode)
	}

	failed := false
	switch {
	case s.cfg.SuccessMatch != "":
		failed = !strings.Contains(bodyText, s.cfg.SuccessMatch)
	case s.cfg.FailureMatch != "":
		failed = strings.Contains(bodyText, s.cfg.FailureMatch)
	default:
		failed = resp.StatusCode < 200 || resp.StatusCode >= 400
	}

	s.ok = !failed
	if failed {
		return fmt.Errorf("auth: login verification failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

// --- transport helpers ------------------------------------------------------

// headerInjector adds one fixed header to every outgoing request.
type headerInjector struct {
	base  http.RoundTripper
	name  string
	value string
}

func (h *headerInjector) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set(h.name, h.value)
	return h.base.RoundTrip(r)
}

// cookieInjector replaces the entire Cookie header on every request; any
// cookies a jar might have attached are dropped (static override semantics).
type cookieInjector struct {
	base   http.RoundTripper
	cookie string
}

func (c *cookieInjector) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Del("Cookie")
	r.Header.Set("Cookie", c.cookie)
	return c.base.RoundTrip(r)
}

// reauthTransport retries a request exactly once through a fresh login when
// the origin answers 401/403 (typically an expired session cookie). The
// retry is marked in the request context so it can never cascade.
type reauthTransport struct {
	session *AuthSession
	base    http.RoundTripper
}

func (r *reauthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		return resp, nil
	}
	// Only form sessions can transparently re-login; others get the status
	// they were given.
	if r.session.cfg.Type != AuthForm || req.Context().Value(authRetryKey{}) != nil {
		return resp, nil
	}
	if r.session.Refresh() != nil {
		// Re-login failed: surface the original 401/403 to the caller
		// (its body is returned unconsumed; net/http will close it).
		return resp, nil
	}

	retry := req.Clone(context.WithValue(req.Context(), authRetryKey{}, true))
	// Re-read cookies from the jar: Refresh replaced the server-side session.
	retry.Header.Del("Cookie")
	for _, ck := range r.session.jar.Cookies(retry.URL) {
		retry.AddCookie(ck)
	}
	if retry.Body != nil {
		_ = resp.Body.Close()
		if retry.GetBody == nil {
			return nil, errors.New("auth: cannot replay request body for re-authenticated retry")
		}
		fresh, berr := retry.GetBody()
		if berr != nil {
			return nil, fmt.Errorf("auth: replay request body: %w", berr)
		}
		retry.Body = fresh
	}
	return r.base.RoundTrip(retry)
}

// --- small helpers ----------------------------------------------------------

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// authBrowser is the part of browser.Browser used by the interactive login
// flow. Keeping it an interface lets tests verify DialControl propagation and
// browser teardown without launching Chromium.
type authBrowser interface {
	LoginForm(loginURL, usernameSel, passwordSel, username, password string, extraFields map[string]string, successMatch string, timeout time.Duration) (bool, string, []*http.Cookie, error)
	Close() error
}

// newAuthBrowser is the seam for browser construction. It forwards the gate's
// dial control into browser.New so the login Chromium cannot bypass the scan
// gate the way browser crawl mode could before the guard proxy was added.
var newAuthBrowser = func(control func(network, address string, c syscall.RawConn) error) (authBrowser, error) {
	return browser.New(browser.WithDialControl(control))
}

// loginBrowserLocked performs the login flow in browser (OAuth, SAML,
// SSO, etc.). The user fills in the form in browser, submits it, and the
// session cookie is stored in AuthSession.jar.
// Callers must hold s.mu.
func (s *AuthSession) loginBrowserLocked() error {
	br, err := newAuthBrowser(s.cfg.DialControl)
	if err != nil {
		return fmt.Errorf("auth: browser auth: %w", err)
	}
	// The guard proxy is owned by the Browser. Release it on every path,
	// including a failed login, or the loopback listener and its tunnels leak.
	defer func() { _ = br.Close() }()

	usernameSel := orDefault(s.cfg.BrowserSelectors["username_selector"], "input[type='text'], input[type='email'], input[name='username'], input[name='email']")
	passwordSel := orDefault(s.cfg.BrowserSelectors["password_selector"], "input[type='password'], input[name='password']")

	_, body, cookies, err := br.LoginForm(
		s.cfg.LoginURL,
		usernameSel,
		passwordSel,
		s.cfg.Username,
		s.cfg.Password,
		s.cfg.ExtraFields,
		s.cfg.SuccessMatch,
		defaultAuthTimeout,
	)
	if err != nil {
		return fmt.Errorf("auth: browser login failed: %w", err)
	}

	// Success match check
	switch {
	case s.cfg.SuccessMatch != "":
		if !strings.Contains(body, s.cfg.SuccessMatch) {
			s.ok = false
			return fmt.Errorf("auth: browser login success match not found")
		}
	case s.cfg.FailureMatch != "":
		if strings.Contains(body, s.cfg.FailureMatch) {
			s.ok = false
			return fmt.Errorf("auth: browser login failure match found")
		}
	default:
		lower := strings.ToLower(body)
		if strings.Contains(lower, "login") || strings.Contains(lower, "sign in") || strings.Contains(lower, "password") {
			s.ok = false
			return fmt.Errorf("auth: browser login verification failed - still on login page")
		}
	}

	// Carry the Chromium session cookies into the HTTP client's jar. Without
	// this the login succeeds in the browser but every subsequent scanner
	// request is anonymous.
	if s.jar != nil && len(cookies) > 0 {
		loginURL, perr := url.Parse(s.cfg.LoginURL)
		if perr != nil {
			s.ok = false
			return fmt.Errorf("auth: parse login url for cookies: %w", perr)
		}
		s.jar.SetCookies(loginURL, cookies)
	}

	s.ok = true
	return nil
}
