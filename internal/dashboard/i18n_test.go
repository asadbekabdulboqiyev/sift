package dashboard

// i18n_test.go guards the UZ/EN dictionary: a missing key silently renders a
// raw identifier, and a key present in one language only renders English text
// inside the Uzbek UI. Both are checked statically for the dashboard bundle and
// the standalone /verify page.

import (
	"regexp"
	"strings"
	"testing"
)

var i18nKeyRe = regexp.MustCompile(`'([a-zA-Z][a-zA-Z0-9]*\.[a-zA-Z0-9.]+)'\s*:`)

// dictKeys extracts the keys of one `lang: { ... }` block. The dictionaries are
// flat, so the first closing brace at the block's indentation ends it.
func dictKeys(t *testing.T, src, lang string) map[string]bool {
	t.Helper()
	start := strings.Index(src, lang+": {")
	if start < 0 {
		t.Fatalf("no %q dictionary block", lang)
	}
	rest := src[start:]
	end := strings.Index(rest, "\n  }")
	if end < 0 {
		end = strings.Index(rest, "\n    }")
	}
	if end < 0 {
		t.Fatalf("unterminated %q dictionary block", lang)
	}
	out := map[string]bool{}
	for _, m := range i18nKeyRe.FindAllStringSubmatch(rest[:end], -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		t.Fatalf("%q dictionary has no keys", lang)
	}
	return out
}

func dataI18nKeys(src string) []string {
	re := regexp.MustCompile(`data-i18n="([^"]+)"`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	return out
}

func checkDictionaries(t *testing.T, src, page string) {
	t.Helper()
	en, uz := dictKeys(t, src, "en"), dictKeys(t, src, "uz")
	for k := range en {
		if !uz[k] {
			t.Errorf("key %q exists in en but not uz", k)
		}
	}
	for k := range uz {
		if !en[k] {
			t.Errorf("key %q exists in uz but not en", k)
		}
	}
	for _, k := range dataI18nKeys(page) {
		if !en[k] {
			t.Errorf("data-i18n=%q has no dictionary entry", k)
		}
	}
}

func TestDashboardI18nDictionaries(t *testing.T) {
	checkDictionaries(t, string(dashboardJS), string(dashboardHTML))
}

func TestVerifyPageI18nDictionaries(t *testing.T) {
	checkDictionaries(t, verifyPageHTML, verifyPageHTML)
}
