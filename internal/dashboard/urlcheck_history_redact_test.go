package dashboard

import "testing"

// TestRedactURLForHistory pins audit P6: credentials must never reach the
// persisted history file.
func TestRedactURLForHistory(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://user:pass@example.test/path?x=1", "https://example.test/path?x=1"},
		{"https://example.test/login?token=abc123&next=/home", "https://example.test/login?next=%2Fhome&token=REDACTED"},
		{"https://example.test/cb#access_token=xyz", "https://example.test/cb"},
		{"https://example.test/?API_KEY=sekrit&ok=1", "https://example.test/?API_KEY=REDACTED&ok=1"},
		{"https://example.test/plain", "https://example.test/plain"},
	}
	for _, c := range cases {
		if got := redactURLForHistory(c.in); got != c.want {
			t.Errorf("redactURLForHistory(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Unparseable / host-less input is replaced wholesale, never persisted raw.
	for _, in := range []string{"://bad url with spaces", "example.test/no-scheme", ""} {
		if got := redactURLForHistory(in); got != "<redacted-unparseable-url>" {
			t.Errorf("redactURLForHistory(%q) = %q, want placeholder", in, got)
		}
	}
}
