package saml

// dsig_test.go verifies a SAML assertion signed by *independent* tools:
// libxml2 canonicalized the data (xmllint --exc-c14n) and openssl produced the
// RSA-SHA256 signature. The fixture is therefore a real interop check of the
// canonicalizer and the signature verifier, not a round trip of our own code.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func loadTestCert(t *testing.T) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile("testdata/idp-cert.pem")
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("cert is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func loadSigned(t *testing.T) (*node, *node) {
	t.Helper()
	raw, err := os.ReadFile("testdata/signed-assertion.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	root, err := parseXML(raw)
	if err != nil {
		t.Fatalf("parseXML: %v", err)
	}
	sig := find(root, func(n *node) bool { return n.Name.Local == "Signature" })
	if sig == nil {
		t.Fatal("fixture has no Signature")
	}
	return root, sig
}

func TestVerifySignatureFromIndependentTools(t *testing.T) {
	root, sig := loadSigned(t)
	cert := loadTestCert(t)
	got, err := verifySignature(root, sig, []*x509.Certificate{cert})
	if err != nil {
		t.Fatalf("verifySignature: %v", err)
	}
	if got == nil || !equalBytes(got.Raw, cert.Raw) {
		t.Fatal("verified with the wrong certificate")
	}
}

func TestVerifySignatureRejectsTampering(t *testing.T) {
	cert := loadTestCert(t)
	raw, err := os.ReadFile("testdata/signed-assertion.xml")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	t.Run("payload edit", func(t *testing.T) {
		edited := strings.Replace(string(raw), "alice@example.com", "mallory@example.com", 1)
		root, err := parseXML([]byte(edited))
		if err != nil {
			t.Fatalf("parseXML: %v", err)
		}
		sig := find(root, func(n *node) bool { return n.Name.Local == "Signature" })
		if _, err := verifySignature(root, sig, []*x509.Certificate{cert}); err == nil {
			t.Fatal("a tampered assertion verified")
		}
	})

	t.Run("digest edit", func(t *testing.T) {
		edited := strings.Replace(string(raw), "<ds:DigestValue>", "<ds:DigestValue>A", 1)
		root, err := parseXML([]byte(edited))
		if err != nil {
			t.Fatalf("parseXML: %v", err)
		}
		sig := find(root, func(n *node) bool { return n.Name.Local == "Signature" })
		if _, err := verifySignature(root, sig, []*x509.Certificate{cert}); err == nil {
			t.Fatal("a tampered digest verified")
		}
	})

	t.Run("wrong pinned cert", func(t *testing.T) {
		root, sig := loadSigned(t)
		other := selfSignedCert(t)
		if _, err := verifySignature(root, sig, []*x509.Certificate{other}); err == nil {
			t.Fatal("verified with an unrelated certificate")
		}
	})

	t.Run("keyinfo cert not pinned", func(t *testing.T) {
		root, sig := loadSigned(t)
		other := selfSignedCert(t)
		otherB64 := base64.StdEncoding.EncodeToString(other.Raw)
		ki := child(sig, "KeyInfo")
		xc := find(ki, func(n *node) bool { return n.Name.Local == "X509Certificate" })
		if xc == nil {
			t.Fatal("fixture has no KeyInfo certificate")
		}
		xc.Items = []item{{Text: otherB64}}
		if _, err := verifySignature(root, sig, []*x509.Certificate{cert}); err == nil {
			t.Fatal("a KeyInfo certificate different from the pinned one was accepted")
		}
	})

	t.Run("unsupported transform", func(t *testing.T) {
		root, sig := loadSigned(t)
		tr := find(sig, func(n *node) bool { return n.Name.Local == "Transform" })
		for i := range tr.Attrs {
			if tr.Attrs[i].Name.Local == "Algorithm" {
				tr.Attrs[i].Value = "urn:evil:transform"
			}
		}
		if _, err := verifySignature(root, sig, []*x509.Certificate{cert}); err == nil {
			t.Fatal("an unsupported transform was skipped")
		}
	})

	t.Run("unsupported signature method", func(t *testing.T) {
		root, sig := loadSigned(t)
		sm := find(sig, func(n *node) bool { return n.Name.Local == "SignatureMethod" })
		for i := range sm.Attrs {
			if sm.Attrs[i].Name.Local == "Algorithm" {
				sm.Attrs[i].Value = "urn:evil:alg"
			}
		}
		if _, err := verifySignature(root, sig, []*x509.Certificate{cert}); err == nil {
			t.Fatal("an unsupported signature algorithm was accepted")
		}
	})

	t.Run("nil inputs", func(t *testing.T) {
		if _, err := verifySignature(nil, nil, nil); err == nil {
			t.Fatal("nil inputs verified")
		}
	})
}

// selfSignedCert builds an unrelated certificate for negative tests.
func selfSignedCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "other"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}
