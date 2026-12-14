package urlcheck

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Offline mode must not build an HTTP client (and therefore makes no request),
// and it must say what it skipped instead of pretending it checked.
func TestOfflineMakesNoNetworkCalls(t *testing.T) {
	orig := newURLCheckHTTPClient
	built := false
	newURLCheckHTTPClient = func(u *url.URL, hops *[]RedirectHop) *http.Client {
		built = true
		return orig(u, hops)
	}
	defer func() { newURLCheckHTTPClient = orig }()

	res := CheckWithOptions(context.Background(), "https://example.com/login?user=1", Options{Offline: true})
	if built {
		t.Fatal("offline mode built an HTTP client")
	}
	if res.Verdict == "" || res.Verdict == "INVALID" {
		t.Fatalf("offline mode must still produce a verdict: %+v", res)
	}
	sawDNS, sawNetwork := false, false
	for _, c := range res.Checks {
		switch c.Name {
		case "DNS resolution":
			sawDNS = strings.Contains(strings.ToLower(c.Detail), "offline")
		case "Network checks":
			sawNetwork = true
		}
	}
	if !sawDNS || !sawNetwork {
		t.Fatalf("offline mode must name what it skipped: %+v", res.Checks)
	}
}
