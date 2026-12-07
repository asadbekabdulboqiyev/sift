package certificate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const pdfCertMarkerPrefix = "%SIFT-CERT-JSON-V1:"
const pdfCertMarkerSuffix = ":%SIFT-CERT-JSON-V1%"

// RenderPDF renders a certificate as a PDF.
// It prefers a Chrome/Chromium headless print of the HTML certificate so the
// PDF matches the HTML design, but only when the result verifies: the
// verifier rebuilds the internal renderer's objects byte for byte, and
// Chrome's PDF dialect never matches that reconstruction, so an unverified
// Chrome PDF would produce downloads that fail their own verification (this
// is exactly what happened on Windows CI, where Chrome/Edge is present).
// Anything Chrome produces that does not verify falls back to the built-in
// styled PDF renderer, which is byte-rebuildable by construction.
func RenderPDF(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: no certificate to render")
	}
	if b, err := renderPDFViaChrome(c); err == nil && len(b) > 0 {
		if _, verr := VerifyPDF(b, nil, false); verr == nil {
			return b, nil
		}
	}
	return renderStyledCertPDF(c)
}

func renderPDFViaChrome(c *Certificate) ([]byte, error) {
	chrome := findChrome()
	if chrome == "" {
		return nil, fmt.Errorf("chrome not found")
	}
	html := HTML(c)
	dir, err := os.MkdirTemp("", "sift-cert-pdf-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	in := filepath.Join(dir, "cert.html")
	out := filepath.Join(dir, "cert.pdf")
	if err := os.WriteFile(in, []byte(html), 0600); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- chrome path is discovered from known local locations; args are fixed.
	cmd := exec.CommandContext(ctx, chrome,
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--print-to-pdf="+out,
		"--no-pdf-header-footer",
		"--allow-file-access-from-files",
		in,
	)
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("chrome print-to-pdf: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	// #nosec G304 -- out is a temp file this function just created, not user input.
	b, err := os.ReadFile(out)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || !bytes.HasPrefix(b, []byte("%PDF")) {
		return nil, fmt.Errorf("chrome produced invalid pdf")
	}
	return embedCertMarker(b, c)
}

func embedCertMarker(pdf []byte, c *Certificate) ([]byte, error) {
	// Keep full certificate (including HTML) so VerifyBytes can validate document hash.
	j, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	marker := []byte("\n" + pdfCertMarkerPrefix + base64.StdEncoding.EncodeToString(j) + pdfCertMarkerSuffix + "\n")
	return append(pdf, marker...), nil
}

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

func findChrome() string {
	candidates := []string{
		os.Getenv("SIFT_CHROME_BIN"),
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
	}
	if runtime.GOOS != "darwin" {
		candidates = append(candidates, "google-chrome", "chromium-browser", "chromium", "google-chrome-stable")
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if filepath.IsAbs(c) {
			// #nosec G703 -- c comes from the operator's SIFT_CHROME_BIN or a
			// fixed allowlist; only an absolute path is stat-ed here.
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
