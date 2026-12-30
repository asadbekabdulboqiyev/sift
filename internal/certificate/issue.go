package certificate

import (
	"crypto/ed25519"
	"fmt"
	"strings"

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
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV3) + certHTMLRevocationBlock(false, "", "")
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
	NormalizeAssessmentGrades(&a)
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV4) + certHTMLRevocationBlock(false, "", "")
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
//
// The display fields are left empty; use IssueV5Display to sign them.
func IssueV5(kp *attest.Keypair, a Assessment, prevHash string, experimentReference string) (*Certificate, error) {
	return issueV5(kp, a, prevHash, experimentReference, Envelope{})
}

// IssueV5Display is IssueV5 with the v5 display fields set before signing, so
// the signature covers them: the live verification URL and the issuing
// organization. A field assigned after signing would leave the stored page
// disagreeing with the signed certificate.
func IssueV5Display(kp *attest.Keypair, a Assessment, prevHash, experimentReference, verifyURL, organization string) (*Certificate, error) {
	return issueV5(kp, a, prevHash, experimentReference, Envelope{
		VerifyURL:    strings.TrimSpace(verifyURL),
		Organization: strings.TrimSpace(organization),
	})
}

func issueV5(kp *attest.Keypair, a Assessment, prevHash string, experimentReference string, env Envelope) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	return issueV5With(func(a Assessment, bound string, env Envelope) (*Certificate, error) {
		return SignV5(kp, a, bound, env)
	}, a, prevHash, experimentReference, env)
}

// issueV5With is the two-pass v5 issuance over an arbitrary V5 signer: the
// first pass computes the seal template hash, the second signs it. A remote
// signer therefore costs exactly two signing calls, same as a local key.
func issueV5With(signV5 func(Assessment, string, Envelope) (*Certificate, error), a Assessment, prevHash string, experimentReference string, env Envelope) (*Certificate, error) {
	// The signed form must be the stored form: normalize invalid UTF-8 before
	// anything is derived from these values (see jsonRoundTrip).
	a = jsonRoundTrip(a)
	env = jsonRoundTrip(env)
	NormalizeAssessmentGrades(&a)
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	bound := RenderHTML(a, "SIGNATURE_PLACEHOLDER", "KEY_PLACEHOLDER", a.SignedAt, VersionV5) + certHTMLRevocationBlock(false, "", "")
	env.SignedAt = a.SignedAt
	env.ValidityPeriod = validityPeriod
	env.PreviousCertificateHash = prevHash
	env.ExperimentReference = experimentReference

	probe, err := signV5(a, bound, env)
	if err != nil {
		return nil, err
	}
	probe.CertificateID = CertificateID(probe)
	env.SealTemplateSHA, err = SealTemplateHash(HTML(probe), probe.Signature, probe.CertificateID)
	if err != nil {
		return nil, err
	}

	cert, err := signV5(a, bound, env)
	if err != nil {
		return nil, err
	}
	cert.CertificateID = CertificateID(cert)
	cert.HTML = HTML(cert)
	return cert, nil
}

// IssueV6 is Issue with the ss-cert/v6 institutional payload. The
// institutional block is validated before anything is rendered, the serial and
// Merkle root are filled deterministically when the caller left them empty, and
// the seal template is signed in the same two-pass way as v5.
func IssueV6(kp *attest.Keypair, a Assessment, prevHash, experimentReference string, inst Institutional) (*Certificate, error) {
	return IssueV6Envelope(kp, a, prevHash, experimentReference, inst, Envelope{})
}

// IssueV6Envelope is IssueV6 with the v5 display fields (verify URL,
// organization) signed as well.
func IssueV6Envelope(kp *attest.Keypair, a Assessment, prevHash, experimentReference string, inst Institutional, extra Envelope) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	// The signed form must be the stored form: normalize invalid UTF-8 before
	// the serial, the Merkle root or the bound document are derived from it.
	a = jsonRoundTrip(a)
	inst = jsonRoundTrip(inst)
	extra = jsonRoundTrip(extra)
	if err := ValidateAssessmentInput(a); err != nil {
		return nil, err
	}
	inst.EnsureSerial(a.Target + "\x00" + a.SignedAt)
	// Normalize first so bound/signature/render all use one grade+verdict.
	NormalizeAssessmentGrades(&a)
	if strings.TrimSpace(inst.AssuranceGrade) == "" {
		inst.AssuranceGrade = AssuranceGradeFor(a)
	} else {
		inst.AssuranceGrade = normalizeCanonicalGrade(inst.AssuranceGrade)
	}
	// Keep assessment and institutional grade in lockstep when both are valid.
	if gradeRank(inst.AssuranceGrade) >= 0 && gradeRank(a.Grade) >= 0 && gradeRank(inst.AssuranceGrade) < gradeRank(a.Grade) {
		inst.AssuranceGrade = a.Grade
	}
	if gradeRank(inst.AssuranceGrade) >= 0 {
		a.Grade = inst.AssuranceGrade
		a.Verdict = AssuranceLabel(inst.AssuranceGrade)
	}
	if inst.SubjectURI == "" {
		inst.SubjectURI = a.Target
	}
	if err := ValidateInstitutional(&inst); err != nil {
		return nil, err
	}

	// Every finding gets its remediation summary before the document is
	// bound, so the summary is part of both the signed payload and the page
	// a verifier re-renders.
	a = WithRemediationSummaries(a)

	// The institutional block is part of the page body (outside the seal), so
	// the bound render must carry it: a placeholder render would hash a
	// different document than the one finally stored.
	bound := appendV6RevocationBlock(RenderHTMLMeta(a, DocumentMeta{
		Signature:     "SIGNATURE_PLACEHOLDER",
		PublicKey:     "KEY_PLACEHOLDER",
		SignedAt:      a.SignedAt,
		Version:       VersionV6,
		Institutional: &inst,
	}), `<div class="revocation"><span class="ok">Standalone Ed25519 Signed Artifact</span> · Verify offline via sift verify</div>`)
	// The Merkle root covers the attested evidence, so the document hash must
	// be part of it. It is the same value signEnvelopeWith computes below.
	a.DocumentSHA = documentSHA(bound)
	if strings.TrimSpace(inst.MerkleRoot) == "" {
		root, err := EvidenceMerkleRoot(a)
		if err != nil {
			return nil, err
		}
		inst.MerkleRoot = root
	}
	env := extra
	env.SignedAt = a.SignedAt
	env.ValidityPeriod = validityPeriod
	env.PreviousCertificateHash = prevHash
	env.ExperimentReference = experimentReference
	probe, err := SignV6(kp, a, bound, env, inst)
	if err != nil {
		return nil, err
	}
	probe.CertificateID = CertificateID(probe)
	env.SealTemplateSHA, err = SealTemplateHash(HTML(probe), probe.Signature, probe.CertificateID)
	if err != nil {
		return nil, err
	}
	cert, err := SignV6(kp, a, bound, env, inst)
	if err != nil {
		return nil, err
	}
	cert.CertificateID = CertificateID(cert)
	cert.HTML = HTML(cert)
	return cert, nil
}
