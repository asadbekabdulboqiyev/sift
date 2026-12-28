package certificate

// fuzz_targets_test.go — coverage-guided fuzzing for the parsers that read
// attacker-controlled certificate bytes.
//
// A certificate is untrusted input: it arrives over the web verify endpoint as
// JSON or as a PDF/HTML with an embedded marker. A panic here is a denial of
// service against the verifier, so these targets explore the JSON decoder, the
// marker extractor and the pentest report parser with hostile bytes.

import (
	"testing"
)

// FuzzVerifyBytes feeds arbitrary bytes to the certificate verifier.
func FuzzVerifyBytes(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`{"schema_version":"sift.certificate/v2"}`),
		[]byte(`{"schema_version":"v1","assessment":{}}`),
		[]byte(`{"signature":"AAAA","certificate_id":"x"}`),
		[]byte(`{"payload":"%%%","alg":"ed25519"}`),
		[]byte("\xff\xfe\x00\x01"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		// The result is irrelevant: the contract is "no panic".
		_, _ = VerifyBytes(data)
	})
}

// FuzzExtractCertMarker feeds arbitrary document bytes to the embedded marker
// extractor that pulls the signed certificate out of a rendered PDF/HTML.
func FuzzExtractCertMarker(f *testing.F) {
	seeds := [][]byte{
		[]byte("no marker here"),
		[]byte(pdfCertMarkerPrefix + pdfCertMarkerSuffix),
		[]byte(pdfCertMarkerPrefix + "!!not-base64!!" + pdfCertMarkerSuffix),
		[]byte(pdfCertMarkerPrefix + "e30=" + pdfCertMarkerSuffix), // base64("{}")
		[]byte("%PDF-1.4\n" + pdfCertMarkerPrefix + "AAAA" + pdfCertMarkerSuffix),
		[]byte(pdfCertMarkerPrefix), // unterminated
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = extractEmbeddedCertMarkerBytes(data)
	})
}

// FuzzParsePentestReport feeds arbitrary bytes to the pentest report parser.
func FuzzParsePentestReport(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{"target":"https://example.com","findings":[]}`),
		[]byte(`{"findings":[{"severity":"high","title":"x"}]}`),
		[]byte(`{"overall_score":"not-a-number"}`),
		[]byte("\x00\x01\x02"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = ParsePentestReport(data)
	})
}

// FuzzVerifyPDF feeds arbitrary documents to the printed-certificate verifier:
// the marker path, the PDF evidence parser and the page-digest comparison all
// read attacker-controlled bytes. The marker extractor has its own target; this
// one exercises everything downstream of it.
func FuzzVerifyPDF(f *testing.F) {
	seeds := [][]byte{
		[]byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"),
		[]byte("not a pdf at all"),
		[]byte(pdfCertMarkerPrefix + "e30=" + pdfCertMarkerSuffix), // base64("{}")
		[]byte("%PDF-1.4\n" + pdfCertMarkerPrefix + "eyJzY2hlbWFfdmVyc2lvbiI6InNpZnQuY2VydGlmaWNhdGUvdjIifQ==" + pdfCertMarkerSuffix),
		[]byte(pdfCertMarkerPrefix), // unterminated marker
		// Corrupt /ByteRange: a PDF signature whose byte range points past the
		// file, is negative, or overlaps.
		[]byte("%PDF-1.4\n1 0 obj\n<< /Type /Sig /ByteRange [0 999999999 0 0] /Contents <00> >>\nendobj\n%%EOF"),
		[]byte("%PDF-1.4\n1 0 obj\n<< /Type /Sig /ByteRange [-1 -2 -3 -4] /Contents <ff> >>\nendobj\n%%EOF"),
		[]byte("%PDF-1.4\n1 0 obj\n<< /Type /Sig /ByteRange [0 10 5 10] /Contents <00ff> >>\nendobj\n%%EOF"),
		// ASN.1 DER junk in the signature contents.
		[]byte("%PDF-1.4\n" + pdfCertMarkerPrefix + "e30=" + pdfCertMarkerSuffix + "\n%\x30\x82\xff\xff\x02\x01"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		// The result is irrelevant: the contract is "no panic".
		_, _ = VerifyPDF(data, nil, false)
		_, _ = VerifyPDF(data, nil, true)
		_, _, _, _ = pdfSignatureByteRange(data)
	})
}
