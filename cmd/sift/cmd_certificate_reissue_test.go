package main

// cmd_certificate_reissue_test.go - `--out` must never be a silent no-op.
//
// The verify path used to write a PDF only when --format was pdf/all, and a
// printed PDF input ignored --out entirely: both exited 0 having written
// nothing. These tests pin that every requested format lands on disk, and that
// re-issuing from a PDF copies the verified file byte for byte.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

func reissueTestCertificate() *certificate.Certificate {
	a := pdfTestAssessment()
	return &certificate.Certificate{
		Version:    certificate.VersionV3,
		Assessment: a,
		SignedAt:   a.SignedAt,
	}
}

func TestWriteReissuedHonorsEveryFormat(t *testing.T) {
	c := reissueTestCertificate()
	dir := t.TempDir()
	cases := map[string][]string{
		"json": {".json"},
		"html": {".html"},
		"pdf":  {".pdf"},
		"all":  {".json", ".html", ".pdf"},
	}
	for format, exts := range cases {
		stem := filepath.Join(dir, "cert-"+format)
		writeReissued(stem, format, c, nil)
		for _, ext := range exts {
			path := stem + ext
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("%s: %v", format, err)
			}
			if info.Size() == 0 {
				t.Errorf("%s: %s is empty", format, path)
			}
		}
	}
}

// TestWriteReissuedFromPDFCopiesBytes: a verified PDF is already the sealed
// printable copy; re-issuing it must preserve it exactly (including any
// PKCS#7 signature) instead of re-rendering a look-alike.
func TestWriteReissuedFromPDFCopiesBytes(t *testing.T) {
	c := reissueTestCertificate()
	original := []byte("%PDF-1.4 original printed copy")
	out := filepath.Join(t.TempDir(), "copy")
	writeReissued(out, "pdf", c, original)
	got, err := os.ReadFile(out + ".pdf")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("the PDF was re-rendered instead of copied: %q", got)
	}
}
