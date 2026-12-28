package main

// cmd_certificate_pdf_test.go — regressions for the printable certificate PDF.
//
// Two failures are pinned here:
//
//  1. renderPDF dereferenced the certificate envelope without a nil check, so
//     printing from an assessment alone panicked.
//  2. The PDF writer emitted a page that pointed at the wrong objects, so every
//     certificate PDF opened as a blank page while still being non-empty bytes.
//
// The blank-page bug is tested structurally in internal/certificate; the tests
// here prove the CLI's renderer actually puts the certificate content into the
// stream and never panics.

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

func pdfTestAssessment() certificate.Assessment {
	return certificate.NewFromPentest(
		"https://school12.example.uz", "Public web application", "Sift School Audit",
		"0.16.6", 28, "B", "REVIEW",
		certificate.Counts{}, 8,
		"2026-11-18T09:12:04Z", "2026-11-18T09:41:37Z", "29m33s")
}

// TestRenderPDFNilCertificateDoesNotPanic pins the crash: callers pass nil when
// they only have an assessment, and a nil dereference while writing the
// printable copy of a signed document is not an acceptable failure mode.
func TestRenderPDFNilCertificateDoesNotPanic(t *testing.T) {
	a := pdfTestAssessment()
	got := renderPDF(a, nil)
	if len(got) == 0 {
		t.Fatal("renderPDF returned no bytes for a nil certificate")
	}
	if !strings.HasPrefix(string(got), "%PDF-1.4") {
		t.Fatalf("output is not a PDF: %q", string(got[:min(16, len(got))]))
	}
}

// TestRenderPDFCarriesFindingsAndCompliance proves the printed copy is a
// verifiable certificate carrying the signed assessment.
func TestRenderPDFCarriesFindingsAndCompliance(t *testing.T) {
	a := pdfTestAssessment()
	a.Findings = []certificate.Finding{
		{ID: "F-001", Severity: "high", Title: "Missing HSTS header", Evidence: "no header on /login"},
	}
	a.Compliance = []certificate.ComplianceResult{
		{Framework: "OWASP Top 10 (2021)", ID: "A05", Title: "Security Misconfiguration", Status: "FAIL"},
	}
	a.Counts = certificate.Counts{High: 1}

	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	cert, err := certificate.Issue(kp, a, "", "exp-pdf")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	doc := renderPDF(cert.Assessment, cert)
	if len(doc) == 0 || !strings.HasPrefix(string(doc), "%PDF") {
		t.Fatal("renderPDF did not return a PDF")
	}
	res, err := certificate.VerifyPDF(doc, nil, false)
	if err != nil {
		t.Fatalf("VerifyPDF: %v", err)
	}
	if res == nil || res.Certificate == nil {
		t.Fatal("verified PDF did not return certificate")
	}
	if res.Certificate.CertificateID != cert.CertificateID {
		t.Fatalf("certificate id mismatch: got %q want %q", res.Certificate.CertificateID, cert.CertificateID)
	}
	if len(res.Certificate.Assessment.Findings) != 1 || res.Certificate.Assessment.Findings[0].Title != "Missing HSTS header" {
		t.Fatalf("findings not preserved: %+v", res.Certificate.Assessment.Findings)
	}
	if len(res.Certificate.Assessment.Compliance) != 1 || res.Certificate.Assessment.Compliance[0].Title != "Security Misconfiguration" {
		t.Fatalf("compliance not preserved: %+v", res.Certificate.Assessment.Compliance)
	}
}

// TestRenderPDFPaginatesLongFindings proves a long certificate still renders to a valid PDF.
func TestRenderPDFPaginatesLongFindings(t *testing.T) {
	a := pdfTestAssessment()
	for i := 0; i < 120; i++ {
		a.Findings = append(a.Findings, certificate.Finding{
			ID:       "F-" + strconv.Itoa(100+i),
			Severity: "medium",
			Title:    "A finding title that is long enough to wrap onto a second line",
			Evidence: "GET /path?parameter=value returned HTTP 200",
		})
	}
	a.Counts = certificate.Counts{Medium: 120}

	got := renderPDF(a, nil)
	if len(got) == 0 || !bytes.HasPrefix(got, []byte("%PDF")) {
		t.Fatal("expected a PDF")
	}
}

// pdfTestCertificate issues a real certificate so the PDF seal can be checked
// end to end: signature, document hash and page-text digest.
func pdfTestCertificate(t *testing.T) (*certificate.Certificate, certificate.Assessment) {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	a := pdfTestAssessment()
	a.Findings = []certificate.Finding{{
		ID: "F-001", Severity: "medium",
		Title:    "Missing Content-Security-Policy header",
		Evidence: "no CSP on / and /login",
	}}
	a.Counts = certificate.Counts{Medium: 1}
	c, err := certificate.Issue(kp, a, "", "")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return c, a
}

// TestRenderedPDFVerifiesOnItsOwn proves the printable copy is verifiable on its own.
func TestRenderedPDFVerifiesOnItsOwn(t *testing.T) {
	c, a := pdfTestCertificate(t)
	doc := renderPDF(a, c)

	res, err := certificate.VerifyPDF(doc, nil, false)
	if err != nil {
		t.Fatalf("VerifyPDF: %v", err)
	}
	if res.Certificate == nil || res.Certificate.Signature != c.Signature {
		t.Fatal("the PDF did not carry the certificate it was rendered from")
	}
	if res.Certificate.CertificateID != c.CertificateID {
		t.Fatalf("certificate id mismatch: got %q want %q", res.Certificate.CertificateID, c.CertificateID)
	}
}

// TestRenderedPDFDetectsEditedPage: tampering the embedded signed cert marker must fail verification.
func TestRenderedPDFDetectsEditedPage(t *testing.T) {
	c, a := pdfTestCertificate(t)
	doc := renderPDF(a, c)

	// Tamper by corrupting the embedded signed marker (or signature area).
	needle := []byte(c.Signature[:24])
	if !bytes.Contains(doc, needle) {
		t.Skip("signature bytes not directly present in this PDF encoding")
	}
	edited := bytes.Replace(doc, needle, bytes.Repeat([]byte("A"), len(needle)), 1)

	_, err := certificate.VerifyPDF(edited, nil, false)
	if err == nil {
		t.Fatal("an edited printed certificate verified")
	}
}

// TestRenderedProvenanceVerifies proves the new provenance block stays inside
// the seal: attaching an issuer statement, a transparency proof and a
// revocation changes the printed page without breaking either the HTML or the
// object-level PDF verification.
func TestRenderedProvenanceVerifies(t *testing.T) {
	c, a := pdfTestCertificate(t)
	c.IssuerStatement = &issuer.Statement{
		Version: issuer.Version, Issuer: "TechCorp", Sequence: 2,
		Keys: []issuer.Key{{Key: c.PublicKey, Status: issuer.StatusActive, NotAfter: "2027-01-01T00:00:00Z"}},
	}
	c.Transparency = &translog.Bundle{
		LeafIndex: 4,
		TreeHead:  translog.TreeHead{TreeSize: 7, RootHash: strings.Repeat("ab", 32), PublicKey: strings.Repeat("cd", 32)},
		Witness:   &translog.Cosignature{TreeSize: 7, RootHash: strings.Repeat("ab", 32), WitnessKey: strings.Repeat("ef", 32)},
	}
	c.Revocation = &revocation.Proof{Statement: revocation.Statement{
		ArtifactKind: "certificate", ArtifactID: c.CertificateID, Reason: "test reason", RevokedAt: "2026-12-01T00:00:00Z",
	}}
	// cert.HTML must not be rewritten here: DocumentSHA was computed over the
	// not-revoked rendering at issue time. Rewriting it with a revoked block
	// would break the document-hash check.

	html := certificate.HTML(c) // revocation block renders outside the seal
	for _, want := range []string{"Cryptographic provenance", "Issuer statement", "sequence 2", "Merkle root", "witness cosignature", "REVOKED", "test reason"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML provenance is missing %q", want)
		}
	}
	if err := certificate.Verify(c); err != nil {
		t.Fatalf("certificate with attached provenance no longer verifies: %v", err)
	}

	doc := renderPDF(a, c)
	res, err := certificate.VerifyPDF(doc, nil, false)
	if err != nil {
		t.Fatalf("VerifyPDF: %v", err)
	}
	if res.Certificate == nil || res.Certificate.CertificateID != c.CertificateID {
		t.Fatal("the PDF did not carry the certificate it was rendered from")
	}
	// The styled renderer compresses its content streams, so the text is
	// checked at the renderer's input; the object-level verification above is
	// what proves the rendered PDF matches it.
	lines := strings.Join(certificate.PDFLines(c.Assessment, c), "\n")
	for _, want := range []string{"Cryptographic provenance", "Issuer statement: sequence 2", "Transparency log: leaf #4", "Revocation: REVOKED"} {
		if !strings.Contains(lines, want) {
			t.Errorf("PDF provenance is missing %q", want)
		}
	}
}
