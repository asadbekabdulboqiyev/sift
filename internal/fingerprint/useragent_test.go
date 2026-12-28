package fingerprint

// useragent_test.go - the UA/Client-Hint pair must tell one coherent story.
//
// A WAF that cross-checks JA3/JA4 against the User-Agent and Sec-CH-UA blocks
// a client whose layers disagree, so these tests pin the mapping and the
// agreement between the three functions rather than exact strings.

import (
	"strings"
	"testing"
)

// everyProfile lists every Profile constant; a new one must be added here so
// the coherence checks below cover it.
func everyProfile() []Profile {
	return []Profile{
		Default, Golang, Chrome, Chrome120, Chrome133, Firefox, Firefox102,
		Safari, Edge, IOS, AndroidOkHttp, Randomized, RandomizedALPN, RandomizedNoALPN,
	}
}

func TestUAForKeepsTheCallersUAWhenUnset(t *testing.T) {
	for _, p := range []Profile{Default, Golang} {
		if ua := UAFor(p); ua != "" {
			t.Errorf("UAFor(%q) = %q, want empty (caller keeps its own UA)", p, ua)
		}
	}
}

func TestUAForKnownBrowsers(t *testing.T) {
	cases := map[Profile]string{
		Chrome:        "Chrome/133",
		Chrome133:     "Chrome/133",
		Chrome120:     "Chrome/120",
		Firefox:       "Firefox/121",
		Firefox102:    "Firefox/121",
		Safari:        "Version/17.4 Safari/605.1.15",
		Edge:          "Edg/133",
		IOS:           "iPhone OS 17_4",
		AndroidOkHttp: "okhttp/4.12.0",
		Randomized:    "Chrome/133",
	}
	for p, want := range cases {
		if ua := UAFor(p); !strings.Contains(ua, want) {
			t.Errorf("UAFor(%q) = %q, missing %q", p, ua, want)
		}
	}
}

// An unknown profile falls back to the generic Chrome UA rather than "".
func TestUAForUnknownFallsBack(t *testing.T) {
	ua := UAFor(Profile("nope"))
	if !strings.Contains(ua, "Chrome/") {
		t.Errorf("unknown profile UA = %q, want a generic Chrome UA", ua)
	}
}

// The hints must agree with the UA: same browser, same major version, same
// platform. This is the package's whole reason to exist.
func TestHeadersForAgreeWithUA(t *testing.T) {
	for _, p := range everyProfile() {
		ua := UAFor(p)
		h := HeadersFor(p)

		ch, hasCH := h["Sec-CH-UA"]
		// Firefox and okhttp send no client hints; everything else with a UA does.
		wantHints := ua != "" && !strings.Contains(ua, "Firefox/") && !strings.Contains(ua, "okhttp/")
		if hasCH != wantHints {
			t.Errorf("%q: Sec-CH-UA present = %v, want %v (UA %q)", p, hasCH, wantHints, ua)
			continue
		}
		if !hasCH {
			continue
		}

		switch {
		case strings.Contains(ua, "Chrome/133") && !strings.Contains(ua, "Edg/"):
			if !strings.Contains(ch, "Google Chrome") || !strings.Contains(ch, `v="133"`) {
				t.Errorf("%q: Sec-CH-UA %q does not match the Chrome 133 UA", p, ch)
			}
		case strings.Contains(ua, "Chrome/120"):
			if !strings.Contains(ch, "Google Chrome") || !strings.Contains(ch, `v="120"`) {
				t.Errorf("%q: Sec-CH-UA %q does not match the Chrome 120 UA", p, ch)
			}
		case strings.Contains(ua, "Edg/"):
			if !strings.Contains(ch, "Microsoft Edge") {
				t.Errorf("%q: Sec-CH-UA %q does not say Edge", p, ch)
			}
		case strings.Contains(ua, "Version/17") && strings.Contains(ua, "Safari"):
			if !strings.Contains(ch, "Safari") {
				t.Errorf("%q: Sec-CH-UA %q does not say Safari", p, ch)
			}
		}

		// Platform agreement.
		plat := h["Sec-CH-UA-Platform"]
		switch {
		case strings.Contains(ua, "Windows"):
			if plat != `"Windows"` {
				t.Errorf("%q: platform %q with a Windows UA", p, plat)
			}
		case strings.Contains(ua, "Macintosh"):
			if plat != `"macOS"` {
				t.Errorf("%q: platform %q with a macOS UA", p, plat)
			}
		case strings.Contains(ua, "iPhone"):
			if plat != `"iOS"` || h["Sec-CH-UA-Mobile"] != "?1" {
				t.Errorf("%q: platform %q mobile %q with an iOS UA", p, plat, h["Sec-CH-UA-Mobile"])
			}
		}
	}
}

// Resolve applies the default and returns the same pair as the two functions.
func TestResolve(t *testing.T) {
	p, ua, h := Resolve(Default)
	if p != Golang || ua != "" || len(h) != 0 {
		t.Errorf("Resolve(Default) = (%q, %q, %v), want (golang, empty, no hints)", p, ua, h)
	}
	p, ua, h = Resolve(Chrome)
	if p != Chrome || ua != UAFor(Chrome) || len(h) == 0 {
		t.Errorf("Resolve(Chrome) = (%q, %q, %d hints)", p, ua, len(h))
	}
	if h["Sec-CH-UA-Mobile"] != "?0" {
		t.Errorf("desktop Chrome mobile hint = %q, want ?0", h["Sec-CH-UA-Mobile"])
	}
}
