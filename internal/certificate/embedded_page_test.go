package certificate

import (
	"strings"
	"testing"
)

func TestVerifyEmbeddedPage(t *testing.T) {
	c := &Certificate{HTML: `<html><body><div class="target">https://x</div><div class="seal">seal</div></body></html>`}
	page := `<html><body><div class="target">https://x</div><div class="seal">a bigger seal with the data block</div><div class="sheet annex">annex</div></body></html>`
	if err := VerifyEmbeddedPage(page, c); err != nil {
		t.Fatalf("an intact page must pass: %v", err)
	}
	altered := strings.Replace(page, "https://x", "https://y", 1)
	if err := VerifyEmbeddedPage(altered, c); err == nil {
		t.Fatal("an altered visible body was accepted")
	}
	// No stored page: old formats are skipped, never rejected.
	if err := VerifyEmbeddedPage(altered, &Certificate{}); err != nil {
		t.Fatalf("a certificate without a stored page must be skipped: %v", err)
	}
}
