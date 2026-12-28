package certificate

// pdf_v6_qr_test.go - the seal QR and its caption are one promise.
//
// The payload threshold used to be 280 while the encoder's real capacity is
// 213 bytes: certificates whose payload landed in between were printed with
// "SCAN TO VERIFY" over an empty square.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

func TestQRCaptionMatchesTheQR(t *testing.T) {
	// A long target used to push the payload into the broken band.
	c := hostileV6Cert()
	c.Assessment.Target = "https://bank.example/" + strings.Repeat("segment/", 20)
	if _, err := sealqr.Encode(certQRPayloadV6(c), sealqr.ECM); err != nil {
		t.Fatalf("the seal payload no longer fits: %v", err)
	}
	_, all := v6DrawnLines(t, c)
	if !strings.Contains(strings.Join(all, " "), "SCAN TO VERIFY") {
		t.Fatal("the QR is drawable but its caption is missing")
	}

	// An id no QR can carry: no QR, so no caption.
	c = hostileV6Cert()
	c.CertificateID = strings.Repeat("x", 500)
	if _, err := sealqr.Encode(certQRPayloadV6(c), sealqr.ECM); err == nil {
		t.Fatal("expected the oversized id to exceed the QR capacity")
	}
	_, all = v6DrawnLines(t, c)
	if strings.Contains(strings.Join(all, " "), "SCAN TO VERIFY") {
		t.Fatal("the caption is printed with no QR behind it")
	}
}
