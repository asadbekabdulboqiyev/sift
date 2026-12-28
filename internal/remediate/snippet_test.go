package remediate

import "testing"

func TestFixSnippet_CommonFindings(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"hsts", []string{"Missing HSTS", "Strict-Transport-Security"}, "Strict-Transport-Security"},
		{"rate limit", []string{"Missing Rate Limiting"}, "limit_req_zone"},
		{"bola", []string{"BOLA/IDOR"}, "owner_id"},
		{"tls", []string{"Weak TLS1.0"}, "TLS1.2"},
		{"verbose", []string{"Verbose error stack trace"}, "stack traces"},
	}
	for _, tc := range cases {
		got := FixSnippet(tc.in...)
		if got == "" || !contains(got, tc.want) {
			t.Fatalf("%s: got %q", tc.name, got)
		}
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (index(s, sub) >= 0) }
func index(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
