package certificate

import (
	"crypto/ed25519"
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// validityPeriod is the human-readable validity shown in the seal and the PDF.
// It is a signed envelope field in ss-cert/v2 and v3.
const validityPeriod = "90 days"

// Issue renders, binds and signs one assessment. The document's SHA-256 is
// computed over the rendered body with a placeholder seal, then the real
// signature seal is applied for display — so the JSON, the HTML and the PDF all
// describe the same signed evidence and a tampered body still fails Verify.
//
// Both the CLI (`Sift certificate`) and the dashboard call this, so
// the two cannot produce certificates that verify differently.
//
// prevHash is the SHA-256 of the previously issued certificate JSON (empty for
// the first one). experimentReference identifies the source experiment/run this
// certificate attests to.
//
// The certificate is ss-cert/v3: the validity, the chain link, the source
// reference and the envelope signing time are part of the signed payload, the
// findings carry the full evidence tuple, and they are canonically ordered.
func Issue(kp *attest.Keypair, a Assessment, prevHash string, experimentReference string) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV3)
	cert, err := SignV3(kp, a, bound, Envelope{
		SignedAt:                a.SignedAt,
		ValidityPeriod:          validityPeriod,
		PreviousCertificateHash: prevHash,
		ExperimentReference:     experimentReference,
	})
	if err != nil {
		return nil, err
	}
	cert.CertificateID = CertificateID(cert)
	// The seal block is excluded from the document hash, so rendering the final
	// signature into it cannot invalidate the signature computed above. v2
	// verification additionally requires the stored page to equal this exact
	// rendering.
	cert.HTML = HTML(cert)
	return cert, nil
}

// IssueV4 is Issue with the ss-cert/v4 layout: the fixed A4 certificate page
// (compact seal) and the paginated annex. The signed payload semantics are v3's
// exactly; v3 certificates keep verifying against their frozen renderer.
func IssueV4(kp *attest.Keypair, a Assessment, prevHash string, experimentReference string) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV4)
	cert, err := SignV4(kp, a, bound, Envelope{
		SignedAt:                a.SignedAt,
		ValidityPeriod:          validityPeriod,
		PreviousCertificateHash: prevHash,
		ExperimentReference:     experimentReference,
	})
	if err != nil {
		return nil, err
	}
	cert.CertificateID = CertificateID(cert)
	cert.HTML = HTML(cert)
	return cert, nil
}

// IssueV5 is Issue with the ss-cert/v5 payload: v3's assessment plus the
// signed display fields and the seal-template hash. The template is computed
// with one provisional signature, then the certificate is signed again with
// the hash in its payload: the template normalizes the signature and id away,
// so the second signature normalizes to the same template.
func IssueV5(kp *attest.Keypair, a Assessment, prevHash string, experimentReference string) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV5)
	env := Envelope{
		SignedAt:                a.SignedAt,
		ValidityPeriod:          validityPeriod,
		PreviousCertificateHash: prevHash,
		ExperimentReference:     experimentReference,
	}

	probe, err := SignV5(kp, a, bound, env)
	if err != nil {
		return nil, err
	}
	probe.CertificateID = CertificateID(probe)
	env.SealTemplateSHA, err = SealTemplateHash(HTML(probe), probe.Signature, probe.CertificateID)
	if err != nil {
		return nil, err
	}

	cert, err := SignV5(kp, a, bound, env)
	if err != nil {
		return nil, err
	}
	cert.CertificateID = CertificateID(cert)
	cert.HTML = HTML(cert)
	return cert, nil
}
