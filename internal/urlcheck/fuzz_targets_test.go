package urlcheck

// fuzz_targets_test.go — fuzzing for the host-string heuristics. These run on
// arbitrary, unicode-heavy hostnames from a URL a user pasted, so they must
// never panic on odd byte sequences.

import "testing"

// FuzzDetectBrandLookalike feeds arbitrary host strings to the brand matcher.
func FuzzDetectBrandLookalike(f *testing.F) {
	for _, s := range []string{
		"", "example.com", "www.google.com", "paypa1.com",
		"аpple.com", // Cyrillic 'а'
		"xn--80ak6aa92e.com", "sub.paypal.evil.com", "GOOGLE.COM",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, host string) {
		if len(host) > 1<<14 {
			t.Skip()
		}
		_, _, _ = detectBrandLookalike(host)
	})
}

// FuzzConfusableChars feeds arbitrary host strings to the homograph detector.
func FuzzConfusableChars(f *testing.F) {
	for _, s := range []string{
		"", "example.com", "аpple.com", "раураl.com", "日本語.jp", "a\u200bb",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, host string) {
		if len(host) > 1<<14 {
			t.Skip()
		}
		_ = hasConfusableChars(host)
	})
}
