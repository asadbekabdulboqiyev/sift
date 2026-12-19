package certificate

// export.go - multi-standard interoperability exports for a sealed certificate:
// W3C Verifiable Credential 2.0 (JSON-LD + Ed25519 data-integrity proof) and an
// RFC 5280 X.509 attestation carrier with the Sift OID extension.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// OIDSiftAttestation is the private-enterprise OID of the Sift attestation
// extension carried by the X.509 export (1.3.6.1.4.1.99999.1).
var OIDSiftAttestation = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

// ── W3C Verifiable Credential 2.0 ────────────────────────────────────────

// W3CProof is the data-integrity proof of the exported credential.
type W3CProof struct {
	Type               string `json:"type"`
	Cryptosuite        string `json:"cryptosuite"`
	Created            string `json:"created"`
	VerificationMethod string `json:"verificationMethod"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue"`
}

// W3CVC is the exported Verifiable Credential document.
type W3CVC struct {
	Context           []string       `json:"@context"`
	ID                string         `json:"id"`
	Type              []string       `json:"type"`
	Issuer            string         `json:"issuer"`
	ValidFrom         string         `json:"validFrom"`
	ValidUntil        string         `json:"validUntil,omitempty"`
	CredentialSubject map[string]any `json:"credentialSubject"`
	Proof             *W3CProof      `json:"proof,omitempty"`
}

// base58btc encodes b with the Bitcoin alphabet (multibase 'z' body).
func base58btc(b []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	x := new(big.Int).SetBytes(b)
	var out []byte
	mod := new(big.Int)
	zero := big.NewInt(0)
	base := big.NewInt(58)
	for x.Cmp(zero) > 0 {
		x.DivMod(x, base, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// w3cCanonical returns the canonical bytes the credential proof covers: the
// document without its proof, in the sorted-key canonical form the trust kernel
// shares with the browser and Python verifiers.
func w3cCanonical(vc W3CVC) ([]byte, error) {
	vc.Proof = nil
	raw, err := json.Marshal(vc)
	if err != nil {
		return nil, err
	}
	return trustkernel.CanonicalJSON(raw)
}

// VerifyW3CVC checks the credential's Ed25519 proof against pub.
func VerifyW3CVC(vc W3CVC, pub ed25519.PublicKey) error {
	if vc.Proof == nil || vc.Proof.ProofValue == "" {
		return fmt.Errorf("export: credential has no proof")
	}
	if !strings.HasPrefix(vc.Proof.ProofValue, "z") {
		return fmt.Errorf("export: proof value is not multibase base58btc")
	}
	sig := base58Decode(vc.Proof.ProofValue[1:])
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("export: proof value is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	msg, err := w3cCanonical(vc)
	if err != nil {
		return err
	}
	if !attest.VerifySig(pub, msg, sig) {
		return fmt.Errorf("export: credential proof does not verify")
	}
	return nil
}

func base58Decode(s string) []byte {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	index := map[rune]int{}
	for i, r := range alphabet {
		index[r] = i
	}
	x := big.NewInt(0)
	base := big.NewInt(58)
	for _, r := range s {
		v, ok := index[r]
		if !ok {
			return nil
		}
		x.Mul(x, base)
		x.Add(x, big.NewInt(int64(v)))
	}
	out := x.Bytes()
	// Leading '1's encode leading zero bytes.
	var zeros int
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	return append(make([]byte, zeros), out...)
}

// ExportW3CVC renders the certificate as a W3C Verifiable Credential 2.0 and
// signs its canonical form with kp (eddsa-jcs-2022-shaped data-integrity
// proof). The credential embeds the certificate's own seal so the two
// representations cannot describe different evidence.
func ExportW3CVC(c *Certificate, kp *attest.Keypair) (W3CVC, error) {
	if c == nil {
		return W3CVC{}, fmt.Errorf("certificate: nil certificate")
	}
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return W3CVC{}, fmt.Errorf("export: a signing key is required for the credential proof")
	}
	if err := Verify(c); err != nil {
		return W3CVC{}, fmt.Errorf("export: refusing to export an unverifiable certificate: %w", err)
	}
	a := c.Assessment
	serial := ""
	notBefore, notAfter := a.SignedAt, ""
	compliance := []map[string]string{}
	quorum := []map[string]string{}
	if c.Institutional != nil {
		in := c.Institutional
		serial = in.SerialNumber
		if in.NotBefore != "" {
			notBefore = in.NotBefore
		}
		notAfter = in.NotAfter
		for _, ctl := range sortedControls(in.ComplianceMatrix) {
			compliance = append(compliance, map[string]string{"framework": ctl.Framework, "id": ctl.ID, "title": ctl.Title, "status": ctl.Status})
		}
		for _, so := range sortedSignoffs(in.QuorumSignoffs) {
			quorum = append(quorum, map[string]string{"officer": so.Officer, "keyId": so.KeyID, "signedAt": so.SignedAt})
		}
	}
	id := "urn:sift:certificate:" + c.CertificateID
	subject := map[string]any{
		"id":             a.Target,
		"target":         a.Target,
		"scope":          a.Scope,
		"grade":          a.Grade,
		"verdict":        a.Verdict,
		"riskScore":      a.RiskScore,
		"issuer":         a.Issuer,
		"serialNumber":   serial,
		"compliance":     compliance,
		"quorumSignoffs": quorum,
		"siftCertificate": map[string]any{
			"version":     c.Version,
			"id":          c.CertificateID,
			"publicKey":   c.PublicKey,
			"signature":   c.Signature,
			"documentSha": a.DocumentSHA,
			"sealedAt":    a.SignedAt,
		},
	}
	vc := W3CVC{
		Context: []string{
			"https://www.w3.org/ns/credentials/v2",
			"https://sift.example/credentials/assessment/v1",
		},
		ID:                id,
		Type:              []string{"VerifiableCredential", "SiftSecurityAssessmentCredential"},
		Issuer:            "urn:sift:issuer:" + shortHex(c.PublicKey, 16),
		ValidFrom:         notBefore,
		ValidUntil:        notAfter,
		CredentialSubject: subject,
	}
	msg, err := w3cCanonical(vc)
	if err != nil {
		return W3CVC{}, err
	}
	sig, err := attest.Sign(kp, msg)
	if err != nil {
		return W3CVC{}, err
	}
	vc.Proof = &W3CProof{
		Type:               "DataIntegrityProof",
		Cryptosuite:        "eddsa-jcs-2022",
		Created:            a.SignedAt,
		VerificationMethod: "urn:sift:issuer:" + shortHex(c.PublicKey, 16) + "#ed25519",
		ProofPurpose:       "assertionMethod",
		ProofValue:         "z" + base58btc(sig),
	}
	return vc, nil
}

// ── X.509 attestation carrier ────────────────────────────────────────────

// siftX509Attestation is the DER payload of the Sift OID extension. Every
// field is a string so the encoding is stable and readable in
// `openssl x509 -text`.
type siftX509Attestation struct {
	Format         string
	Version        string
	CertificateID  string
	IssuerKey      string
	DocumentSHA256 string
	PayloadSHA256  string
	Signature      string
	SerialNumber   string
	NotBefore      string
	NotAfter       string
}

// ExportX509PEM renders an RFC 5280 self-signed certificate whose Sift OID
// extension carries the attestation. The X.509 signature is a deterministic
// container signature (the subject key is derived from the sealed certificate);
// the attestation inside is the ss-cert Ed25519 signature, which is what a
// verifier checks. `openssl x509 -in cert.pem -text -noout` parses it natively.
func ExportX509PEM(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	if err := Verify(c); err != nil {
		return nil, fmt.Errorf("export: refusing to export an unverifiable certificate: %w", err)
	}
	payload, err := SignedPayload(c)
	if err != nil {
		return nil, err
	}
	payloadSHA := sha256.Sum256(payload)

	serial := ""
	notBefore := time.Now().UTC().Add(-time.Minute)
	notAfter := notBefore.Add(90 * 24 * time.Hour)
	country := ""
	if c.Institutional != nil {
		serial = c.Institutional.SerialNumber
		country = c.Institutional.IssuerDN.C
		if nb, err := time.Parse(time.RFC3339, c.Institutional.NotBefore); err == nil {
			notBefore = nb
		}
		if na, err := time.Parse(time.RFC3339, c.Institutional.NotAfter); err == nil {
			notAfter = na
		}
	}
	if serial == "" {
		serial = c.CertificateID
	}
	serialInt := new(big.Int).SetBytes(sha256Bytes(serial))

	att := siftX509Attestation{
		Format:         "sift-attestation/v1",
		Version:        c.Version,
		CertificateID:  c.CertificateID,
		IssuerKey:      c.PublicKey,
		DocumentSHA256: c.Assessment.DocumentSHA,
		PayloadSHA256:  hex.EncodeToString(payloadSHA[:]),
		Signature:      c.Signature,
		SerialNumber:   serial,
		NotBefore:      notBefore.UTC().Format(time.RFC3339),
		NotAfter:       notAfter.UTC().Format(time.RFC3339),
	}
	der, err := asn1.Marshal(att)
	if err != nil {
		return nil, err
	}

	// Deterministic subject key: reproducibility over a fresh random key. The
	// attestation's authenticity comes from the embedded ss-cert signature,
	// not from this container's self-signature.
	seed := sha256.Sum256([]byte("sift-x509-attestation/v1\x00" + c.Signature + "\x00" + c.PublicKey))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	subject := pkix.Name{
		CommonName:   "Sift Attestation " + c.CertificateID,
		Organization: []string{orDash(c.Assessment.Issuer)},
		SerialNumber: serial,
	}
	if country != "" {
		subject.Country = []string{country}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serialInt,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:    OIDSiftAttestation,
			Value: der,
		}},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), nil
}

// ReadX509Attestation extracts the Sift attestation from a PEM certificate.
func ReadX509Attestation(certPEM []byte) (siftX509Attestation, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return siftX509Attestation{}, fmt.Errorf("export: no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return siftX509Attestation{}, err
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDSiftAttestation) {
			continue
		}
		var att siftX509Attestation
		if _, err := asn1.Unmarshal(ext.Value, &att); err != nil {
			return siftX509Attestation{}, err
		}
		return att, nil
	}
	return siftX509Attestation{}, fmt.Errorf("export: certificate carries no Sift attestation extension")
}

func sha256Bytes(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "Sift"
	}
	return s
}
