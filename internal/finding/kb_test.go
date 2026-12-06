package finding

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRemediationURLMapsKnownFamilies(t *testing.T) {
	t.Setenv("SIFT_KB_URL", "")
	cases := []struct {
		name string
		in   Finding
		want string
	}{
		{"csp", Finding{Title: "Missing Content-Security-Policy header"}, "missing-csp"},
		{"hsts", Finding{Title: "Missing Strict-Transport-Security"}, "missing-hsts"},
		{"clickjacking", Finding{Title: "Missing X-Frame-Options (clickjacking)"}, "clickjacking"},
		{"tls", Finding{Title: "Weak TLS protocol version"}, "weak-tls"},
		{"cors", Finding{Title: "CORS allows any origin"}, "cors"},
		{"env", Finding{Title: "Exposed .env file"}, "exposed-env-git"},
		{"sqli", Finding{Title: "SQL injection in id parameter"}, "sql-injection"},
		{"xss", Finding{Title: "Reflected XSS"}, "xss"},
		{"jwt", Finding{Title: "JWT accepts alg:none"}, "jwt"},
		{"ports", Finding{Title: "Open port 6379"}, "open-ports"},
		{"rate", Finding{Title: "No rate limit on login"}, "rate-limit"},
		{"capacity", Finding{Title: "Capacity limit reached during load test"}, "rate-limit"},
		{"cwe", Finding{Title: "Unspecified weakness", CWE: "CWE-79"}, "xss"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RemediationURL(tc.in)
			want := DefaultKBBaseURL + "/#" + tc.want
			if got != want {
				t.Fatalf("RemediationURL = %q, want %q", got, want)
			}
		})
	}
}

func TestRemediationURLHonoursEnvAndFallsBack(t *testing.T) {
	t.Setenv("SIFT_KB_URL", "https://kb.example.uz/")
	if got, want := RemediationURL(Finding{Title: "Missing CSP"}), "https://kb.example.uz/#missing-csp"; got != want {
		t.Fatalf("env override = %q, want %q", got, want)
	}
	if got := RemediationURL(Finding{Title: "Something entirely unknown"}); got != "" {
		t.Fatalf("unmatched finding got a link: %q", got)
	}
	f := Finding{Title: "Missing CSP", RemediationURL: "https://issuer.example/#x"}
	f.AttachRemediationURL()
	if f.RemediationURL != "https://issuer.example/#x" {
		t.Fatalf("AttachRemediationURL overwrote an issuer value: %q", f.RemediationURL)
	}
}

// TestEveryRuleAnchorExistsInPortal keeps the deep links honest: a slug that
// no portal entry defines lands the reader on a missing section.
func TestEveryRuleAnchorExistsInPortal(t *testing.T) {
	path := filepath.Join("..", "..", "website", "kb", "assets", "content.js")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("portal content not available: %v", err)
	}
	slugs := map[string]bool{}
	for _, m := range regexp.MustCompile(`slug:\s*'([a-z0-9-]+)'`).FindAllStringSubmatch(string(data), -1) {
		slugs[m[1]] = true
	}
	if len(slugs) == 0 {
		t.Fatal("no slugs found in the portal content")
	}
	for _, rule := range kbRules {
		if !slugs[rule.slug] {
			t.Errorf("deep-link anchor %q has no portal entry", rule.slug)
		}
	}
	// And the portal must cover every family the rules can produce.
	seen := map[string]bool{}
	for _, rule := range kbRules {
		seen[rule.slug] = true
	}
	for slug := range slugs {
		if !seen[slug] {
			t.Errorf("portal entry %q is unreachable from any finding rule", slug)
		}
	}
	_ = strings.TrimSpace
}
