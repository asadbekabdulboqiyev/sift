package certificate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

func decodeQRDet(t *testing.T, c *Certificate) (digest, sig, id []byte) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(c.QRDet)
	if err != nil {
		t.Fatalf("qr_det is not base64url: %v", err)
	}
	if len(raw) != 104 {
		t.Fatalf("qr_det is %d bytes, want 104 (hash 32 + signature 64 + key id 8)", len(raw))
	}
	return raw[:32], raw[32:96], raw[96:]
}

func TestQRDetCarriesAVerifiableDetachedSignature(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV4(kp, validAssessment(), "", "exp-qr")
	if err != nil {
		t.Fatal(err)
	}
	digest, sig, id := decodeQRDet(t, c)

	if got := hex.EncodeToString(digest); got != c.Assessment.DocumentSHA {
		t.Fatalf("qr_det digest = %s, want document_sha %s", got, c.Assessment.DocumentSHA)
	}
	if !bytes.Equal(id, kp.Public[:8]) {
		t.Fatalf("qr_det key id = %x, want the first 8 bytes of the issuer key", id)
	}
	if !ed25519.Verify(kp.Public, digest, sig) {
		t.Fatal("qr_det signature must verify over the digest with the issuer key")
	}

	// It must fit the seal's QR encoder together with the verifier URL.
	url := DefaultVerifyURL + "#det=" + c.QRDet
	if len(url) > 213 {
		t.Fatalf("det URL is %d bytes, more than a version-10 EC M QR holds (213)", len(url))
	}
	if _, err := sealqr.DataURI(url, sealqr.ECM, 4); err != nil {
		t.Fatalf("the det URL does not fit the QR encoder: %v", err)
	}
}

// An attacker changes one signature byte: the detached check must fail.
func TestQRDetRejectsAChangedByte(t *testing.T) {
	kp, _ := attest.GenerateKeypair()
	c, err := IssueV4(kp, validAssessment(), "", "exp-qr")
	if err != nil {
		t.Fatal(err)
	}
	digest, sig, _ := decodeQRDet(t, c)
	bad := append([]byte(nil), sig...)
	bad[17] ^= 0x01
	if ed25519.Verify(kp.Public, digest, bad) {
		t.Fatal("a flipped signature bit must not verify")
	}
}

// An attacker copies the QR of another (validly signed) certificate.
func TestQRDetFromAnotherCertificateDoesNotVerify(t *testing.T) {
	kp, _ := attest.GenerateKeypair()
	one, err := IssueV4(kp, validAssessment(), "", "exp-qr-1")
	if err != nil {
		t.Fatal(err)
	}
	other := validAssessment()
	other.Target = "https://other.example/different"
	two, err := IssueV4(kp, other, "", "exp-qr-2")
	if err != nil {
		t.Fatal(err)
	}
	d1, _, _ := decodeQRDet(t, one)
	d2, s2, _ := decodeQRDet(t, two)
	if bytes.Equal(d1, d2) {
		t.Fatal("the two certificates must have different document digests")
	}
	if ed25519.Verify(kp.Public, d1, s2) {
		t.Fatal("the signature of another certificate must not verify over this digest")
	}
}
