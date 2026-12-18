package saml

// dsig.go — XML Signature verification for SAML, restricted to the algorithms
// an identity provider actually uses and to the exact node set Sift trusts.
//
// Supported: exc-c14n (+ enveloped-signature transform), RSASSA-PKCS1-v1_5
// with SHA-256/384/512, RSA-PSS with SHA-256, and ECDSA with SHA-256, over
// SHA-256/384/512 digests.
//
// Every failure is an error: no transform is ever skipped, an unsupported
// algorithm is refused by name, the digest is compared before the signature is
// checked, and when KeyInfo carries a certificate it must be the pinned one.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Algorithm URIs.
const (
	algExcC14N         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algExcC14NComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
	algEnveloped       = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	algRSASHA256       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algRSASHA384       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	algRSASHA512       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	algRSAPSSSHA256    = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
	algECDSASHA256     = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	algDigestSHA256    = "http://www.w3.org/2001/04/xmlenc#sha256"
	algDigestSHA384    = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	algDigestSHA512    = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// verifySignature checks the ds:Signature element sig over the document root
// and returns the pinned certificate whose key verified it.
func verifySignature(root, sig *node, certs []*x509.Certificate) (*x509.Certificate, error) {
	if root == nil || sig == nil {
		return nil, errors.New("saml: nil signature")
	}
	if sig.Name.Local != "Signature" {
		return nil, fmt.Errorf("saml: expected ds:Signature, got %q", sig.Name.Local)
	}
	signedInfo := child(sig, "SignedInfo")
	sigValue := child(sig, "SignatureValue")
	if signedInfo == nil || sigValue == nil {
		return nil, errors.New("saml: signature is missing SignedInfo or SignatureValue")
	}

	// 1. Canonicalization of SignedInfo.
	cm := child(signedInfo, "CanonicalizationMethod")
	if cm == nil {
		return nil, errors.New("saml: signature has no CanonicalizationMethod")
	}
	switch attr(cm, "Algorithm") {
	case algExcC14N:
	case algExcC14NComments:
		return nil, errors.New("saml: exc-c14n with comments is not accepted")
	default:
		return nil, fmt.Errorf("saml: unsupported canonicalization %q", attr(cm, "Algorithm"))
	}

	// 2. Every reference digest.
	refs := childrenNamed(signedInfo, "Reference")
	if len(refs) == 0 {
		return nil, errors.New("saml: signature has no Reference")
	}
	for _, ref := range refs {
		if err := verifyReference(root, sig, ref); err != nil {
			return nil, err
		}
	}

	// 3. The signature over the canonical SignedInfo.
	sm := child(signedInfo, "SignatureMethod")
	if sm == nil {
		return nil, errors.New("saml: signature has no SignatureMethod")
	}
	signedInfoCanon, err := C14N(signedInfo)
	if err != nil {
		return nil, err
	}
	rawSig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(textContent(sigValue)), ""))
	if err != nil || len(rawSig) == 0 {
		return nil, errors.New("saml: SignatureValue is not valid base64")
	}
	if err := checkKeyInfo(sig, certs); err != nil {
		return nil, err
	}
	var lastErr error
	for _, cert := range certs {
		if err := verifySigValue(cert.PublicKey, attr(sm, "Algorithm"), []byte(signedInfoCanon), rawSig); err != nil {
			lastErr = err
			continue
		}
		return cert, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no pinned certificate")
	}
	return nil, fmt.Errorf("saml: signature does not verify with any pinned IdP certificate: %w", lastErr)
}

// verifyReference checks one Reference digest.
func verifyReference(root, sig, ref *node) error {
	uri := attr(ref, "URI")
	var target *node
	switch {
	case uri == "":
		target = root
	case strings.HasPrefix(uri, "#"):
		target = findElementByID(root, uri[1:])
		if target == nil {
			return fmt.Errorf("saml: Reference URI %q matches no element", uri)
		}
	default:
		return fmt.Errorf("saml: external Reference %q is not accepted", uri)
	}

	data := target
	if transforms := child(ref, "Transforms"); transforms != nil {
		for _, tr := range childrenNamed(transforms, "Transform") {
			switch alg := attr(tr, "Algorithm"); alg {
			case algEnveloped:
				data = cloneWithout(data, sig)
				if data == nil {
					return errors.New("saml: enveloped transform removed the referenced element")
				}
			case algExcC14N:
				// Final serialization is exc-c14n (see C14N).
			case algExcC14NComments:
				return errors.New("saml: exc-c14n with comments is not accepted")
			default:
				return fmt.Errorf("saml: unsupported transform %q", alg)
			}
		}
	}
	if data == target {
		// Clone anyway: nothing below mutates, but the canonicalizer must not
		// see stale parent links from a removed sibling.
		data = cloneWithout(target, nil)
	}

	canon, err := C14N(data)
	if err != nil {
		return err
	}
	dm := child(ref, "DigestMethod")
	dv := child(ref, "DigestValue")
	if dm == nil || dv == nil {
		return errors.New("saml: Reference is missing DigestMethod or DigestValue")
	}
	want, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(textContent(dv)), ""))
	if err != nil || len(want) == 0 {
		return errors.New("saml: DigestValue is not valid base64")
	}
	var got []byte
	switch attr(dm, "Algorithm") {
	case algDigestSHA256:
		sum := sha256.Sum256([]byte(canon))
		got = sum[:]
	case algDigestSHA384:
		sum := sha512.Sum384([]byte(canon))
		got = sum[:]
	case algDigestSHA512:
		sum := sha512.Sum512([]byte(canon))
		got = sum[:]
	default:
		return fmt.Errorf("saml: unsupported digest algorithm %q", attr(dm, "Algorithm"))
	}
	if !equalBytes(got, want) {
		return fmt.Errorf("saml: Reference %q digest mismatch", uri)
	}
	return nil
}

// checkKeyInfo enforces that an embedded certificate is one of the pinned ones.
func checkKeyInfo(sig *node, certs []*x509.Certificate) error {
	ki := child(sig, "KeyInfo")
	if ki == nil {
		return nil
	}
	var embedded [][]byte
	walk(ki, func(n *node) bool {
		if n.Name.Local == "X509Certificate" {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(textContent(n)), ""))
			if err == nil && len(der) > 0 {
				embedded = append(embedded, der)
			}
		}
		return true
	})
	if len(embedded) == 0 {
		return nil
	}
	for _, der := range embedded {
		for _, cert := range certs {
			if equalBytes(der, cert.Raw) {
				return nil
			}
		}
	}
	return errors.New("saml: signature KeyInfo certificate is not a pinned IdP certificate")
}

// verifySigValue checks rawSig over msg with pub.
func verifySigValue(pub crypto.PublicKey, alg string, msg, rawSig []byte) error {
	switch alg {
	case algRSASHA256:
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RSA algorithm with a non-RSA key")
		}
		sum := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], rawSig)
	case algRSASHA384:
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RSA algorithm with a non-RSA key")
		}
		sum := sha512.Sum384(msg)
		return rsa.VerifyPKCS1v15(key, crypto.SHA384, sum[:], rawSig)
	case algRSASHA512:
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RSA algorithm with a non-RSA key")
		}
		sum := sha512.Sum512(msg)
		return rsa.VerifyPKCS1v15(key, crypto.SHA512, sum[:], rawSig)
	case algRSAPSSSHA256:
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RSA algorithm with a non-RSA key")
		}
		sum := sha256.Sum256(msg)
		return rsa.VerifyPSS(key, crypto.SHA256, sum[:], rawSig, nil)
	case algECDSASHA256:
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("ECDSA algorithm with a non-ECDSA key")
		}
		sum := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(key, sum[:], rawSig) {
			return errors.New("ECDSA signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported signature algorithm %q", alg)
	}
}

// equalBytes is a constant-time-ish comparison for public values (digests and
// certificate DER); it avoids an early exit on the first differing byte.
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
