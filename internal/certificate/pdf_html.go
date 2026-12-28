package certificate

import (
	"encoding/base64"
	"fmt"
	"strings"
)

const pdfCertMarkerPrefix = "%SIFT-CERT-JSON-V1:"
const pdfCertMarkerSuffix = ":%SIFT-CERT-JSON-V1%"

// RenderPDF renders a certificate as a PDF with the built-in styled renderer.
//
// It used to prefer a Chrome headless print of the HTML design, but that path
// is gone: the verifier rebuilds the internal renderer's objects byte for
// byte (see documentObjectsMatch), and Chrome's PDF dialect can never match
// that reconstruction, so Chrome-printed downloads failed their own
// verification on any machine with a browser installed (and cost a browser
// launch per render in CI). The internal renderer is deterministic and
// byte-rebuildable on every platform, which is the property the seal relies
// on. PDFs produced by the old Chrome path still verify through their
// embedded certificate marker below.
func RenderPDF(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: no certificate to render")
	}
	return renderStyledCertPDF(c)
}

// extractEmbeddedCertMarkerBytes returns the signed certificate JSON embedded
// by the former Chrome print path (see embedCertMarker's removal in RenderPDF's
// history). Internal-renderer PDFs carry the certificate in their evidence
// object instead and never reach this path successfully.
func extractEmbeddedCertMarkerBytes(pdf []byte) ([]byte, error) {
	s := string(pdf)
	i := strings.Index(s, pdfCertMarkerPrefix)
	if i < 0 {
		return nil, fmt.Errorf("no embedded certificate marker")
	}
	rest := s[i+len(pdfCertMarkerPrefix):]
	j := strings.Index(rest, pdfCertMarkerSuffix)
	if j < 0 {
		return nil, fmt.Errorf("invalid embedded certificate marker")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest[:j]))
	if err != nil {
		return nil, fmt.Errorf("decode embedded certificate marker: %w", err)
	}
	return raw, nil
}
