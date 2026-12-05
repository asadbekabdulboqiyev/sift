package urlcheck

import (
	"fmt"
	"net"
	"testing"
)

func TestIsASCII(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"", true},
		{"example.com", true},
		{"google.com", true},
		{"a-b_c123", true},
		{"~/path", true},
		{"hello world", true},
		{"éxample.com", false},
		{"пример.рф", false},
		{"bücher.de", false},
		{"go🙂gle.com", false},
		{"ascii-only-127.0.0.1", true},
		{"UPPERCASE.COM", true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%v", tc.in), func(t *testing.T) {
			if got := isASCII(tc.in); got != tc.want {
				t.Fatalf("isASCII(%q)=%v want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestHasConfusableChars(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"google.com", false},
		{"example-login.com", false},
		{"gооgle.com", true}, // cyrillic o
		{"раypal.com", true}, // cyrillic a/р
		{"xn--example.com", false},
		{"microsoft.com", false},
		{"microsоft.com", true}, // cyrillic o
		{"apple.com", false},
		{"аррle.com", true}, // cyrillic a/p
		{"safe-domain123.com", false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%v", tc.in), func(t *testing.T) {
			if got := hasConfusableChars(tc.in); got != tc.want {
				t.Fatalf("hasConfusableChars(%q)=%v want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"192.168.1.10", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"172.32.0.1", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"100.64.0.1", false}, // CGNAT (not in private blocks list)
		{"169.254.1.1", true}, // link-local
		{"::1", true},
		{"fe80::1", true},
		{"fc00::1", true},
		{"2001:4860:4860::8888", false},
		{"192.0.2.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("parse ip %s", tc.ip)
			}
			if got := isPrivateIP(ip); got != tc.want {
				t.Fatalf("isPrivateIP(%s)=%v want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestUniqueStrings(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"empty", nil, nil},
		{"single", []string{"a"}, []string{"a"}},
		{"dups", []string{"a", "b", "a", "c", "b"}, []string{"a", "b", "c"}},
		{"case_insensitive_dedupe_keeps_first", []string{"A", "a"}, []string{"A"}},
		{"spaces_kept_as_values", []string{"x", "x", "y"}, []string{"x", "y"}},
		{"all_same", []string{"z", "z", "z"}, []string{"z"}},
		{"already_unique", []string{"a", "b", "c"}, []string{"a", "b", "c"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := uniqueStrings(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("%s: len=%d want %d (%v)", tc.name, len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("%s: got=%v want=%v", tc.name, got, tc.want)
				}
			}
		})
	}
}

func TestTrimErr(t *testing.T) {
	cases := []struct {
		in   error
		want string
	}{
		{nil, ""},
		{net.InvalidAddrError("x"), "x"},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			if got := trimErr(tc.in); got != tc.want {
				t.Fatalf("trimErr(%v)=%q want %q", tc.in, got, tc.want)
			}
		})
	}
	// long error trimmed
	long := ""
	for i := 0; i < 50; i++ {
		long += "very-long-error-"
	}
	got := trimErr(&net.DNSError{Err: long, Name: "example.com"})
	if len(got) > 200 {
		t.Fatalf("trimErr should cap length, got %d", len(got))
	}
	if got == "" {
		t.Fatalf("trimErr should not be empty")
	}
}

func TestLevenshtein(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"a", "", 1},
		{"", "abc", 3},
		{"google", "google", 0},
		{"google", "gooogle", 1},
		{"google", "g00gle", 2},
		{"paypal", "paypa1", 1},
		{"microsoft", "micros0ft", 1},
		{"apple", "applle", 1},
		{"github", "git hub", 1},
		{"amazon", "arnazon", 2},
		{"abc", "xyz", 3},
		{"kitten", "sitting", 3},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_%s", tc.a, tc.b), func(t *testing.T) {
			if got := levenshtein(tc.a, tc.b); got != tc.want {
				t.Fatalf("levenshtein(%q,%q)=%d want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestDetectBrandLookalike(t *testing.T) {
	cases := []struct {
		host      string
		wantBrand string
		wantOK    bool
	}{
		{"google.com", "", false},
		{"accounts.google.com", "", false},
		{"paypal.com", "", false},
		{"gooogle.com", "Google", true},
		{"google-login.com", "Google", true},
		{"micros0ft-support.com", "", false}, // contains "micros0ft" not "microsoft" base; heuristic is limited
		{"appleid-verify.com", "", false},
		{"apple-verify.com", "Apple", true},
		{"paypal-secure.com", "PayPal", true},
		{"github-security.com", "GitHub", true},
		{"amazon-billing.com", "Amazon", true},
		{"netflix-login.com", "Netflix", true},
		{"example.com", "", false},
		{"my-bank.com", "", false},
		{"sift.uz", "", false},
		{"localhost", "", false},
		{"accounts-google.com.verify-login.xyz", "Google", true},
		{"secure-paypal.com.bad.xyz", "PayPal", true},
		{"microsoft-login.com", "Microsoft", true},
		{"icloud-security-alert.com", "Apple", true},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			brand, _, ok := detectBrandLookalike(tc.host)
			if ok != tc.wantOK || (tc.wantOK && brand != tc.wantBrand) {
				t.Fatalf("detectBrandLookalike(%q)=(%q,%v) want (%q,%v)", tc.host, brand, ok, tc.wantBrand, tc.wantOK)
			}
		})
	}
}
