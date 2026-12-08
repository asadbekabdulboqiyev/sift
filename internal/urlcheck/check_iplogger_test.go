package urlcheck

// IP-logger/IP-grabber detection: covert links whose purpose is capturing
// the opener's IP address and device details must never score as safe.

import (
	"context"
	"strings"
	"testing"
	"time"
)

func checkWithTimeout(t *testing.T, raw string) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return Check(ctx, raw)
}

func hasCheckNamed(res Result, name string) (Item, bool) {
	for _, c := range res.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return Item{}, false
}

func TestCheck_IPLoggerKnownHostsAreRisky(t *testing.T) {
	for _, raw := range []string{
		"https://iplogger.org/2abcXYZ",
		"http://www.iplogger.com/xyz",
		"https://grabify.link/A1B2C3",
		"https://sub.iplogger.org/x1",
		"https://blasze.com/abc",
		"https://2no.co/abc",
	} {
		res := checkWithTimeout(t, raw)
		if res.Verdict != "RISKY" || res.RiskScore < 60 {
			t.Errorf("%s: verdict=%s score=%d, want RISKY >=60 (checks=%v)", raw, res.Verdict, res.RiskScore, res.Checks)
			continue
		}
		item, ok := hasCheckNamed(res, "IP logger service")
		if !ok || item.Status != "fail" {
			t.Errorf("%s: missing fail 'IP logger service' check (checks=%v)", raw, res.Checks)
		}
	}
}

func TestCheck_IPLoggerKeywordLookalike(t *testing.T) {
	res := checkWithTimeout(t, "https://iplogger.evil-example.com/x")
	if res.Verdict == "SAFE" || res.RiskScore < 40 {
		t.Fatalf("keyword lookalike: verdict=%s score=%d, want at least CAUTION", res.Verdict, res.RiskScore)
	}
	if _, ok := hasCheckNamed(res, "IP logger keyword"); !ok {
		t.Fatalf("missing 'IP logger keyword' check (checks=%v)", res.Checks)
	}
}

func TestCheck_IPLoggerToolPage(t *testing.T) {
	res := checkWithTimeout(t, "https://iptrackeronline.com/ip-logger/")
	if res.Verdict == "SAFE" || res.RiskScore < 35 {
		t.Fatalf("tool page: verdict=%s score=%d, want at least CAUTION", res.Verdict, res.RiskScore)
	}
	if _, ok := hasCheckNamed(res, "IP logger tool"); !ok {
		t.Fatalf("missing 'IP logger tool' check (checks=%v)", res.Checks)
	}
}

func TestCheck_IPLoggerWordInPathAloneIsNotRisky(t *testing.T) {
	// A benign article ABOUT ip loggers must not be branded an IP logger:
	// the path alone never fires the service/keyword rules.
	res := checkWithTimeout(t, "https://example.com/how-ip-loggers-work")
	if _, ok := hasCheckNamed(res, "IP logger service"); ok {
		t.Fatalf("path-only mention fired the service rule: %v", res.Checks)
	}
	if res.Verdict == "RISKY" {
		t.Fatalf("path-only mention verdict=RISKY score=%d, want below RISKY", res.RiskScore)
	}
	// Joining the words in the host is the keyword rule's job, not the path's.
	if _, ok := hasCheckNamed(res, "IP logger keyword"); ok {
		t.Fatalf("host without logger keywords fired keyword rule: %v", res.Checks)
	}
}

func TestIPLoggerHostMatchAndKeyword(t *testing.T) {
	known := map[string]bool{
		"iplogger.org": true, "www.iplogger.org": true, "a.b.grabify.link": true,
		"blasze.com": true, "2no.co": true, "notiplogger.org": false,
		"iplogger.org.evil.com": false, "example.com": false, "gyazo.com": false,
	}
	for host, want := range known {
		_, ok := ipLoggerHostMatch(host)
		if ok != want {
			t.Errorf("ipLoggerHostMatch(%q) = %v, want %v", host, ok, want)
		}
	}
	if kw := ipLoggerKeyword("myiplogger99.example.com"); kw != "iplogger" {
		t.Errorf("ipLoggerKeyword = %q, want iplogger", kw)
	}
	if kw := ipLoggerKeyword("blogger.example.com"); kw != "" {
		t.Errorf("ipLoggerKeyword(blogger) = %q, want empty (no substring accident)", kw)
	}
}

func TestIPLoggerInChain(t *testing.T) {
	chain := []RedirectHop{
		{URL: "https://short.example/x", Host: "short.example"},
		{URL: "https://iplogger.org/abc", Host: "iplogger.org"},
	}
	host, ok := ipLoggerInChain(chain, "https://iplogger.org/abc")
	if !ok || host != "iplogger.org" {
		t.Fatalf("chain to logger: (%q,%v), want (iplogger.org,true)", host, ok)
	}
	if _, ok := ipLoggerInChain(nil, "https://example.com/"); ok {
		t.Fatal("benign final URL reported as logger")
	}
	if _, ok := ipLoggerInChain(chain[:1], "https://example.com/landing"); ok {
		t.Fatal("benign chain reported as logger")
	}
	if !strings.Contains("iplogger", "logger") {
		t.Fatal("sanity")
	}
}
