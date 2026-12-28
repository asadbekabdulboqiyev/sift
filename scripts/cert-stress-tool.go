//go:build ignore

// cert-stress-tool.go — issue a certificate with many findings to check how
// the HTML annex and the PDF paginate.
//
//	go run scripts/cert-stress-tool.go <findings> <out-dir>
//
// It re-signs with the same fixed demo key the fixtures use (seed 0x11), so the
// output is a real, valid certificate.

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func fixedKeypair(seed byte) *attest.Keypair {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	return &attest.Keypair{Private: priv, Public: pub}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: cert-stress-tool.go <findings> <out-dir>")
		os.Exit(2)
	}
	n, err := strconv.Atoi(os.Args[1])
	if err != nil || n < 1 {
		fmt.Fprintln(os.Stderr, "findings must be a positive integer")
		os.Exit(2)
	}
	dir := os.Args[2]
	if err := os.MkdirAll(dir, 0o750); err != nil {
		panic(err)
	}

	severities := []string{"critical", "high", "medium", "low", "info"}
	findings := make([]certificate.Finding, 0, n)
	counts := certificate.Counts{}
	for i := 0; i < n; i++ {
		sev := severities[i%len(severities)]
		switch sev {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		default:
			counts.Info++
		}
		findings = append(findings, certificate.Finding{
			ID:          fmt.Sprintf("F-%03d", i+1),
			Severity:    sev,
			Title:       fmt.Sprintf("Stress finding %d with a reasonably long title", i+1),
			Evidence:    fmt.Sprintf("evidence-%d", i+1),
			URL:         "https://demo.sift.dev/stress",
			CWE:         "CWE-89",
			Confidence:  "high",
			Remediation: "fix it",
		})
	}

	a := certificate.Assessment{
		Tool: "Sift", ToolVersion: "1.4.0-demo",
		Target: "https://demo.sift.dev/stress", Scope: "web application",
		Started: "2026-12-01T09:20:00Z", Ended: "2026-12-01T09:20:12Z", Duration: "12s",
		RiskScore: 34, Grade: "B", Verdict: "MODERATE",
		Counts:    counts,
		OWASPPass: 7, Profile: "templates",
		Findings: findings,
		Issuer:   "Sift Demo Issuer", SignedAt: "2026-12-01T09:30:00Z",
	}

	kp := fixedKeypair(0x11)
	issue := certificate.Issue
	if len(os.Args) > 3 && os.Args[3] == "v4" {
		issue = certificate.IssueV4
	}
	cert, err := issue(kp, a, "", "exp-stress-0001")
	if err != nil {
		panic(err)
	}

	// The printable page, not the pre-seal bound document: certificate.HTML
	// renders the real seal (signature, id, QR, provenance) and embeds the
	// signed JSON, which is what makes the file verifiable.
	page := certificate.HTML(cert)
	htmlPath := filepath.Join(dir, "stress.html")
	if err := os.WriteFile(htmlPath, []byte(page), 0o600); err != nil {
		panic(err)
	}
	pdfBytes, err := certificate.RenderPDF(cert)
	if err != nil {
		panic(err)
	}
	pdfPath := filepath.Join(dir, "stress.pdf")
	if err := os.WriteFile(pdfPath, pdfBytes, 0o600); err != nil {
		panic(err)
	}
	_ = time.Now
	fmt.Printf("findings=%d html=%s (%d bytes) pdf=%s (%d bytes)\n", n, htmlPath, len(cert.HTML), pdfPath, len(pdfBytes))
}
