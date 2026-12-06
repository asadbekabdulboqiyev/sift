package urlcheck

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOfficialDomainsNotFlaggedAsLookalike(t *testing.T) {
	// Real/official brand domains and subdomains must not be treated as impersonation.
	cases := []struct {
		host      string
		wantBrand string
	}{
		{"google.com", "Google"},
		{"www.google.com", "Google"},
		{"accounts.google.com", "Google"},
		{"mail.google.com", "Google"},
		{"drive.google.com", "Google"},
		{"docs.google.com", "Google"},
		{"calendar.google.com", "Google"},
		{"api.googleapis.com", "Google"},
		{"translate.googleapis.com", "Google"},
		{"apple.com", "Apple"},
		{"www.apple.com", "Apple"},
		{"id.apple.com", "Apple"},
		{"support.apple.com", "Apple"},
		{"icloud.com", "Apple"},
		{"www.icloud.com", "Apple"},
		{"microsoft.com", "Microsoft"},
		{"www.microsoft.com", "Microsoft"},
		{"login.microsoftonline.com", "Microsoft"},
		{"outlook.live.com", "Microsoft"},
		{"paypal.com", "PayPal"},
		{"www.paypal.com", "PayPal"},
		{"github.com", "GitHub"},
		{"api.github.com", "GitHub"},
		{"amazon.com", "Amazon"},
		{"www.amazon.com", "Amazon"},
		{"facebook.com", "Facebook"},
		{"www.facebook.com", "Facebook"},
		{"instagram.com", "Instagram"},
		{"www.instagram.com", "Instagram"},
		{"telegram.org", "Telegram"},
		{"web.telegram.org", "Telegram"},
		{"netflix.com", "Netflix"},
		{"www.netflix.com", "Netflix"},
		{"yahoo.com", "Yahoo"},
		{"mail.yahoo.com", "Yahoo"},
		{"binance.com", "Binance"},
		{"www.binance.com", "Binance"},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			brand, legit, ok := detectBrandLookalike(tc.host)
			if ok {
				t.Fatalf("official domain flagged as lookalike: host=%s brand=%s legit=%s", tc.host, brand, legit)
			}
			official, matched := officialBrandMatch(tc.host)
			if !matched {
				t.Fatalf("expected official brand match for %s", tc.host)
			}
			if official != tc.wantBrand {
				t.Fatalf("official brand=%q want %q", official, tc.wantBrand)
			}
		})
	}
}

func TestObviousLookalikesDetected(t *testing.T) {
	cases := []struct {
		host      string
		wantBrand string
	}{
		{"google-login.com", "Google"},
		{"accounts-google.com", "Google"},
		{"secure-google.com", "Google"},
		{"google.com.evil.com", "Google"},
		{"apple-verify.com", "Apple"},
		{"apple-account-security.com", "Apple"},
		{"icloud-login.com", "Apple"},
		{"microsoft-support.com", "Microsoft"},
		{"login-microsoft.com", "Microsoft"},
		{"paypal-secure.com", "PayPal"},
		{"secure-paypal-login.com", "PayPal"},
		{"github-security-alert.com", "GitHub"},
		{"amazon-billing-update.com", "Amazon"},
		{"netflix-account-verify.com", "Netflix"},
		{"facebook-login-security.com", "Facebook"},
		{"instagram-verify-account.com", "Instagram"},
		{"telegram-support-login.com", "Telegram"},
		{"yahoo-account-reset.com", "Yahoo"},
		{"binance-wallet-verify.com", "Binance"},
		{"gooogle.com", "Google"},
		{"gogle.com", "Google"},
		{"paypa1.com", "PayPal"},
		{"githab.com", "GitHub"},
		{"netfl1x.com", "Netflix"},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			brand, _, ok := detectBrandLookalike(tc.host)
			if !ok {
				t.Fatalf("expected lookalike detection for %s", tc.host)
			}
			if brand != tc.wantBrand {
				t.Fatalf("brand=%q want %q for %s", brand, tc.wantBrand, tc.host)
			}
		})
	}
}

func TestCheck_EndToEndSignalCases_LocalFast(t *testing.T) {
	// Use local/loopback targets so DNS is instant and RDAP is skipped for IPs.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	t.Run("http_ip_login_is_risky", func(t *testing.T) {
		r := Check(ctx, "http://127.0.0.1:9/login?user=1")
		if r.Verdict != "RISKY" {
			t.Fatalf("verdict=%s score=%d", r.Verdict, r.RiskScore)
		}
		assertCheck(t, r, "HTTPS", "fail")
		assertCheck(t, r, "Host type", "fail")
		assertCheck(t, r, "Suspicious keywords", "warn")
	})

	t.Run("userinfo_trick_is_flagged", func(t *testing.T) {
		r := Check(ctx, "http://user:pass@127.0.0.1:9/path")
		assertCheck(t, r, "URL userinfo", "fail")
	})

	t.Run("backslash_in_raw_url_warns", func(t *testing.T) {
		r := Check(ctx, `http://127.0.0.1:9/\login`)
		assertCheck(t, r, "Backslash in URL", "warn")
	})
}

func TestCheck_DomainSignalCases(t *testing.T) {
	// These cases use non-IP hostnames; RDAP/HTTP may run but DNS usually fails fast
	// for .invalid / nonsense names. Timeouts keep the test bounded.
	t.Run("shortener_host_warns", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "https://bit.ly/abc123")
		assertCheck(t, r, "URL shortener", "warn")
	})

	t.Run("suspicious_tld_and_keywords_warn", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "http://secure-login.verify-account.test.invalid/signin")
		assertCheck(t, r, "Suspicious keywords", "warn")
		assertCheck(t, r, "HTTPS", "fail")
	})

	t.Run("suspicious_tld_xyz_warns", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "http://example-login.xyz/signin")
		assertCheck(t, r, "TLD reputation signal", "warn")
	})

	t.Run("punycode_host_warns", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "http://xn--pple-43d.com/login")
		assertCheck(t, r, "Punycode/IDN", "warn")
	})

	t.Run("unicode_non_ascii_host_warns", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "http://exämple.test.invalid/login")
		found := false
		for _, c := range r.Checks {
			if c.Name == "Punycode/IDN" || c.Name == "Look-alike characters" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected unicode/punycode-related signal, checks=%+v", r.Checks)
		}
	})

	t.Run("confusable_cyrillic_host_fails", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		// Cyrillic а and е in place of Latin a/e.
		r := Check(c2, "http://аpple.com")
		assertCheck(t, r, "Look-alike characters", "fail")
	})
}

func TestRedirectToLocalAndPrivateTargets(t *testing.T) {
	t.Run("redirect_to_localhost_name", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer target.Close()
		targetURL, _ := url.Parse(target.URL)

		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://localhost:"+targetURL.Port()+"/local", http.StatusFound)
		}))
		defer source.Close()
		sourceURL, _ := url.Parse(source.URL)
		u, _ := url.Parse("http://127.0.0.1:" + sourceURL.Port() + "/start")
		out := checkURLHTTP(context.Background(), u)
		assertHTTPCheck(t, out, "Redirect destination", "warn")
	})

	t.Run("redirect_to_private_loopback_ip", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}))
		defer target.Close()
		targetURL, _ := url.Parse(target.URL)
		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:"+targetURL.Port()+"/private", http.StatusFound)
		}))
		defer source.Close()
		sourceURL, _ := url.Parse(source.URL)
		u, _ := url.Parse("http://localhost:" + sourceURL.Port() + "/start")
		out := checkURLHTTP(context.Background(), u)
		assertHTTPCheck(t, out, "Redirect destination", "fail")
		foundPrivate := false
		for _, c := range out.checks {
			if c.Name == "Redirect destination" && (strings.Contains(c.Detail, "private/local IP") || strings.Contains(c.Detail, "IP address host")) {
				foundPrivate = true
			}
		}
		if !foundPrivate {
			t.Fatalf("expected private/local IP detail, got %+v", out.checks)
		}
	})

	t.Run("redirect_to_public_ip", func(t *testing.T) {
		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://8.8.8.8:9/", http.StatusFound)
		}))
		defer source.Close()
		sourceURL, _ := url.Parse(source.URL)
		u, _ := url.Parse("http://localhost:" + sourceURL.Port() + "/start")
		out := checkURLHTTP(context.Background(), u)
		assertHTTPCheck(t, out, "Redirect destination", "fail")
		foundIP := false
		for _, c := range out.checks {
			if c.Name == "Redirect destination" && strings.Contains(c.Detail, "IP address host") {
				foundIP = true
			}
		}
		if !foundIP {
			t.Fatalf("expected IP redirect detail, got %+v", out.checks)
		}
	})
}

func TestHTTPSDowngradeAndObfuscationSignals(t *testing.T) {
	t.Run("https_downgrade_detected", func(t *testing.T) {
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}))
		defer plain.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+"/landing", http.StatusFound)
		}))
		defer tlsSrv.Close()

		// Override the HTTP client factory so the self-signed TLS test server is trusted.
		orig := newURLCheckHTTPClient
		newURLCheckHTTPClient = func(u *url.URL, hops *[]RedirectHop) *http.Client {
			client := orig(u, hops)
			client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test-only
			return client
		}
		defer func() { newURLCheckHTTPClient = orig }()

		u, _ := url.Parse(tlsSrv.URL + "/start")
		out := checkURLHTTP(context.Background(), u)
		assertHTTPCheck(t, out, "HTTPS downgrade", "fail")
	})

	t.Run("http_to_http_is_not_downgrade", func(t *testing.T) {
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}))
		defer plain.Close()
		out := checkURLHTTP(context.Background(), mustParseURL(t, plain.URL))
		for _, c := range out.checks {
			if c.Name == "HTTPS downgrade" {
				t.Fatalf("unexpected HTTPS downgrade on plain HTTP flow: %+v", c)
			}
		}
	})

	t.Run("backslash_helper_signal_via_check", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		r := Check(ctx, `http://127.0.0.1:9/foo\bar`)
		assertCheck(t, r, "Backslash in URL", "warn")
	})
}

func TestHTTPStatusAndReachabilitySignals(t *testing.T) {
	t.Run("404_status_warns", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
		}))
		defer ts.Close()
		out := checkURLHTTP(context.Background(), mustParseURL(t, ts.URL))
		assertHTTPCheck(t, out, "HTTP status", "warn")
	})

	t.Run("500_status_warns", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
		}))
		defer ts.Close()
		out := checkURLHTTP(context.Background(), mustParseURL(t, ts.URL))
		assertHTTPCheck(t, out, "HTTP status", "warn")
	})

	t.Run("200_ok_no_status_warn", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}))
		defer ts.Close()
		out := checkURLHTTP(context.Background(), mustParseURL(t, ts.URL))
		for _, c := range out.checks {
			if c.Name == "HTTP status" {
				t.Fatalf("did not expect HTTP status warning on 200: %+v", c)
			}
		}
		assertHTTPCheck(t, out, "Reachability", "pass")
	})
}

func TestConfusableAndPunycodeHelpers(t *testing.T) {
	t.Run("confusable_cyrillic_a", func(t *testing.T) {
		if !hasConfusableChars("аpple.com") { // Cyrillic а
			t.Fatal("expected confusable")
		}
	})
	t.Run("confusable_cyrillic_o", func(t *testing.T) {
		if !hasConfusableChars("gооgle.com") { // Cyrillic оо
			t.Fatal("expected confusable")
		}
	})
	t.Run("confusable_cyrillic_e", func(t *testing.T) {
		if !hasConfusableChars("googlе.com") { // Cyrillic е
			t.Fatal("expected confusable")
		}
	})
	t.Run("plain_ascii_not_confusable", func(t *testing.T) {
		if hasConfusableChars("google.com") {
			t.Fatal("plain ascii should not be confusable")
		}
	})
	t.Run("punycode_prefix_detected_by_check", func(t *testing.T) {
		c2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel2()
		r := Check(c2, "http://xn--80ak6aa92e.com")
		assertCheck(t, r, "Punycode/IDN", "warn")
	})
}

func assertCheck(t *testing.T, r Result, name, status string) {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name && c.Status == status {
			return
		}
	}
	t.Fatalf("missing check %s/%s in %+v", name, status, r.Checks)
}

func assertHTTPCheck(t *testing.T, out httpCheckResult, name, status string) {
	t.Helper()
	for _, c := range out.checks {
		if c.Name == name && c.Status == status {
			return
		}
	}
	t.Fatalf("missing check %s/%s in %+v", name, status, out.checks)
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return u
}

func TestMoreHomoglyphAndConfusableSignals(t *testing.T) {
	cases := []struct {
		host     string
		wantFail bool // true if "Look-alike characters" should be "fail"
	}{
		// Cyrillic homoglyphs (detected by current heuristic)
		{"аpple.com", true},   // Cyrillic а (U+0430) instead of Latin a
		{"еxample.com", true}, // Cyrillic е (U+0435) instead of Latin e
		{"рaypal.com", true},  // Cyrillic р (U+0440) instead of Latin p
		// Normal ASCII should NOT fail look-alike
		{"example.com", false},
		{"paypal.com", false},
		{"microsoft.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			r := Check(ctx, "http://"+tc.host+"/login")
			found := false
			for _, c := range r.Checks {
				if c.Name == "Look-alike characters" {
					found = true
					if tc.wantFail && c.Status != "fail" {
						t.Fatalf("expected fail for %s, got status=%s detail=%s", tc.host, c.Status, c.Detail)
					}
					if !tc.wantFail && c.Status == "fail" {
						t.Fatalf("unexpected fail for %s: %s", tc.host, c.Detail)
					}
				}
			}
			if tc.wantFail && !found {
				t.Fatalf("expected look-alike characters check for %s, checks=%+v", tc.host, r.Checks)
			}
		})
	}
}

func TestMoreSuspiciousTLDs(t *testing.T) {
	cases := []struct {
		url        string
		wantWarn   bool
		checkName  string
	}{
		{"http://example-login.click/signin", true, "TLD reputation signal"},
		{"http://example-prize.top/login", true, "TLD reputation signal"},
		{"http://example-bonus.xyz/verify", true, "TLD reputation signal"},
		{"http://example-secure.com/login", false, "TLD reputation signal"},
		{"http://example-login.org/verify", false, "TLD reputation signal"},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			r := Check(ctx, tc.url)
			found := false
			for _, c := range r.Checks {
				if c.Name == tc.checkName {
					found = true
					if tc.wantWarn && c.Status != "warn" {
						t.Fatalf("expected warn for %s, got status=%s detail=%s", tc.url, c.Status, c.Detail)
					}
					if !tc.wantWarn && c.Status == "warn" {
						t.Fatalf("unexpected warn for %s: %s", tc.url, c.Detail)
					}
				}
			}
			if tc.wantWarn && !found {
				t.Fatalf("expected TLD check for %s, checks=%+v", tc.url, r.Checks)
			}
		})
	}
}

func TestMultiHopRedirectChain(t *testing.T) {
	// Final: http://127.0.0.1:9/private (private IP -> should fail)
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer final.Close()
	finalURL, _ := url.Parse(final.URL)

	// Hop 2: public domain -> redirects to private IP
	hop2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:"+finalURL.Port()+"/private", http.StatusFound)
	}))
	defer hop2.Close()
	hop2URL, _ := url.Parse(hop2.URL)

	// Hop 1: normal domain -> redirects to hop2
	hop1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, hop2URL.String(), http.StatusFound)
	}))
	defer hop1.Close()
	hop1URL, _ := url.Parse(hop1.URL)

	u, _ := url.Parse("http://localhost:" + hop1URL.Port() + "/start")
	out := checkURLHTTP(context.Background(), u)

	// Should have a redirect chain with at least 2 hops
	if len(out.redirectChain) < 2 {
		t.Fatalf("expected multi-hop redirect chain, got %d hops: %+v", len(out.redirectChain), out.redirectChain)
	}
	// Final hop destination should be flagged as private/local IP
	found := false
	for _, c := range out.checks {
		if c.Name == "Redirect destination" && (strings.Contains(c.Detail, "private/local IP") || strings.Contains(c.Detail, "IP address host")) {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected private/IP redirect destination warning, checks=%+v", out.checks)
	}
}

func TestReputationSignals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	t.Run("brand_in_subdomain_is_fail", func(t *testing.T) {
		// paypal as subdomain label, but registered domain is evil-security.com (not paypal.com)
		r := Check(ctx, "https://paypal.evil-security.com/login")
		assertCheck(t, r, "Brand in subdomain", "fail")
	})

	t.Run("official_subdomain_not_flagged", func(t *testing.T) {
		// accounts.google.com is an official Google subdomain -> should NOT be brand-in-subdomain
		r := Check(ctx, "https://accounts.google.com/login")
		for _, c := range r.Checks {
			if c.Name == "Brand in subdomain" {
				t.Fatalf("official subdomain flagged as brand-in-subdomain: %s", c.Detail)
			}
		}
	})

	t.Run("deep_path_depth_warns", func(t *testing.T) {
		r := Check(ctx, "https://example.com/a/b/c/d/e/f/g/h/i")
		assertCheck(t, r, "Path depth", "warn")
	})

	t.Run("normal_path_depth_passes", func(t *testing.T) {
		r := Check(ctx, "https://example.com/a/b/c")
		assertCheck(t, r, "Path depth", "pass")
	})

	t.Run("random_subdomain_warns", func(t *testing.T) {
		r := Check(ctx, "https://xk7m9p2q.evil.com/")
		assertCheck(t, r, "Random subdomain", "warn")
	})

	t.Run("readable_subdomain_not_random", func(t *testing.T) {
		r := Check(ctx, "https://login.evil.com/")
		for _, c := range r.Checks {
			if c.Name == "Random subdomain" {
				t.Fatalf("readable subdomain flagged as random: %s", c.Detail)
			}
		}
	})

	t.Run("multiple_at_symbols_warns", func(t *testing.T) {
		r := Check(ctx, "http://user:pass@extra@127.0.0.1:9/path")
		assertCheck(t, r, "Multiple @ symbols", "warn")
	})

	t.Run("single_at_no_multiple_signal", func(t *testing.T) {
		r := Check(ctx, "http://user:pass@127.0.0.1:9/path")
		for _, c := range r.Checks {
			if c.Name == "Multiple @ symbols" {
				t.Fatalf("single @ flagged as multiple: %s", c.Detail)
			}
		}
	})
}

func TestURLEncodingObfuscationSignals(t *testing.T) {
	cases := []struct {
		url        string
		wantSignal bool
		signalName string
	}{
		// Double-encoded path traversal attempt
		{"http://127.0.0.1:9/%252e%252e%252fetc/passwd", true, "URL encoding obfuscation"},
		// Normal percent-encoded URL should not trigger
		{"http://127.0.0.1:9/search?q=hello+world", false, "URL encoding obfuscation"},
		// Single-encoded dot is normal, not obfuscation
		{"http://127.0.0.1:9/file.%2ename", false, "URL encoding obfuscation"},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			r := Check(ctx, tc.url)
			found := false
			for _, c := range r.Checks {
				if c.Name == tc.signalName {
					found = true
					if tc.wantSignal && c.Status != "warn" && c.Status != "fail" {
						t.Fatalf("expected signal for %s, got status=%s detail=%s", tc.url, c.Status, c.Detail)
					}
					if !tc.wantSignal && (c.Status == "warn" || c.Status == "fail") {
						t.Fatalf("unexpected signal for %s: %s", tc.url, c.Detail)
					}
				}
			}
			if tc.wantSignal && !found {
				t.Fatalf("expected %s signal for %s, checks=%+v", tc.signalName, tc.url, r.Checks)
			}
		})
	}
}
