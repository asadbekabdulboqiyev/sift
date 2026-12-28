package certificate

import (
	"strings"
	"testing"
)

func TestVerifyEmbeddedPage(t *testing.T) {
	c := &Certificate{HTML: `<html><body><div class="target">https://x</div><div class="seal">seal</div><div class="annex">annex</div></body></html>`}
	page := `<html><body><div class="target">https://x</div><div class="seal">a bigger seal with the data block</div><div class="annex">annex</div></body></html>`
	if err := VerifyEmbeddedPage(page, c); err != nil {
		t.Fatalf("an intact page must pass: %v", err)
	}
	for name, edited := range map[string]string{
		"body":  strings.Replace(page, "https://x", "https://y", 1),
		"annex": strings.Replace(page, "annex</div>", "ANNEX</div>", 1),
	} {
		if err := VerifyEmbeddedPage(edited, c); err == nil {
			t.Fatalf("an altered %s was accepted", name)
		}
	}
	// No stored page: old formats are skipped, never rejected.
	if err := VerifyEmbeddedPage(page, &Certificate{}); err != nil {
		t.Fatalf("a certificate without a stored page must be skipped: %v", err)
	}
}
