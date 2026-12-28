package certificate

// pdf_signature_ranges_test.go - /ByteRange comes from the file, so its
// bounds check must be overflow-safe. ranges[2]+ranges[3] used to wrap int
// and let a crafted range through to make(), which panicked instead of
// returning an error.

import (
	"strings"
	"testing"
)

func TestVerifyPDFSignatureRejectsOverflowingByteRange(t *testing.T) {
	cases := []string{
		"%PDF-1.4\n/ByteRange [0 9223372036854775807 9223372036854775807 9223372036854775807]\n/Contents <00>\n%%EOF",
		"%PDF-1.4\n/ByteRange [0 1 1 9223372036854775807]\n/Contents <00>\n%%EOF",
		"%PDF-1.4\n/ByteRange [0 9223372036854775807 1 1]\n/Contents <00>\n%%EOF",
	}
	for i, in := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("case %d: panic instead of an error: %v", i, r)
				}
			}()
			err := VerifyPDFSignature([]byte(in))
			if err == nil {
				t.Fatalf("case %d: an impossible /ByteRange was accepted", i)
			}
			if !strings.Contains(err.Error(), "ByteRange") && !strings.Contains(err.Error(), "pdf signature") {
				t.Fatalf("case %d: unexpected error: %v", i, err)
			}
		}()
	}
}
