package certificate

import "testing"

// Two embedded certificates must resolve the same way everywhere: the first
// marker in document order wins. The JavaScript port follows the same rule.
func TestExtractEmbeddedJSONTakesTheFirstMarker(t *testing.T) {
	page := `<html>` +
		`<script id="sift-certificate" type="application/sift-certificate+json">{"version":"ss-cert/v4","n":1}</script>` +
		`<script id="sift-certificate" type="application/sift-certificate+json">{"version":"ss-cert/v4","n":2}</script>` +
		`</html>`
	got := ExtractEmbeddedJSON([]byte(page))
	if string(got) != `{"version":"ss-cert/v4","n":1}` {
		t.Fatalf("got %q, want the first embedded certificate", got)
	}
}

// The legacy id-only marker is still accepted, and it too is first-wins.
func TestExtractEmbeddedJSONLegacyMarker(t *testing.T) {
	page := `<script id="sift-certificate">{"version":"ss-cert/v1"}</script>`
	got := ExtractEmbeddedJSON([]byte(page))
	if string(got) != `{"version":"ss-cert/v1"}` {
		t.Fatalf("got %q", got)
	}
}
