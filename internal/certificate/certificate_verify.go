package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// certificate_verify.go - verifying a certificate: the signature over the
// signed payload (v1, v2 and v3), the document hash, the seal consistency
// checks and the assessment/envelope validations the verifier relies on.
// Signing and the data model stay in certificate.go.

// Verify checks the certificate's Ed25519 signature over its signed payload,
// recomputes the document SHA-256 from the embedded HTML, and validates that
// the signed assessment/envelope do not contain contradictory or impossible
// values. It returns nil when the certificate is valid.
//
// v1 and v2 are both accepted. v1 certificates were signed over the assessment
// alone, so their envelope fields remain outside the signature; requiring the
// v2 rules would reject certificates already issued. Everything this build
// issues is v2.
func Verify(c *Certificate) error {
	if c == nil {
		return fmt.Errorf("certificate: nil certificate")
	}
	pub, sig, err := decodeSignature(c)
	if err != nil {
		return err
	}

	var verr error
	switch c.Version {
	case Version:
		verr = verifyV1(c, pub, sig)
	case VersionV2:
		verr = verifyV2(c, pub, sig)
	case VersionV3:
		verr = verifyV3(c, pub, sig)
	case VersionV4:
		verr = verifyV4(c, pub, sig)
	case VersionV5:
		verr = verifyV5(c, pub, sig)
	case VersionV6:
		verr = verifyV6(c, pub, sig)
	default:
		return fmt.Errorf("certificate: unsupported version %q", c.Version)
	}
	if verr != nil {
		return verr
	}
	// Co-signatures are optional and outside the primary payload; when
	// present every one must verify against this exact certificate.
	return verifyCosignatures(c)
}

// decodeSignature decodes the public key and signature an envelope carries.
func decodeSignature(c *Certificate) (ed25519.PublicKey, []byte, error) {
	pub, err := hex.DecodeString(c.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("certificate: malformed public key")
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("certificate: malformed signature")
	}
	return pub, sig, nil
}

// verifyV1 keeps the original ss-cert/v1 signature contract byte for byte so
// certificates issued before v2 continue to verify. The envelope, however, was
// outside that signature: a holder could rewrite validity, the chain link or
// the source reference and recompute the derived id. A v1 envelope carrying
// those claims therefore cannot be authenticated and is refused (CWE-347).
// Bare v1 certificates — the shape Sign itself returns — remain valid.
func verifyV1(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	msg, err := canonical(c.Assessment)
	if err != nil {
		return fmt.Errorf("certificate: canonicalize assessment: %w", err)
	}
	if !attest.VerifySig(pub, msg, sig) {
		return fmt.Errorf("certificate: signature invalid — assessment or signature was altered")
	}
	if got := documentSHA(c.HTML); got != c.Assessment.DocumentSHA {
		return fmt.Errorf("certificate: document hash mismatch — rendered body was altered")
	}
	if err := validateAssessment(c.Assessment); err != nil {
		return err
	}
	if err := validateV1Envelope(c); err != nil {
		return err
	}
	return validateEnvelope(c)
}

// validateV1Envelope refuses v1 claims that have no signature behind them.
// Everything this build issues is v2, where the same fields are covered by the
// envelope signature and remain verifiable.
func validateV1Envelope(c *Certificate) error {
	switch {
	case strings.TrimSpace(c.ValidityPeriod) != "":
		return fmt.Errorf("certificate: v1 validity_period is not signed; re-issue as %s", VersionV2)
	case c.PreviousCertificateHash != "":
		return fmt.Errorf("certificate: v1 previous_certificate_hash is not signed; re-issue as %s", VersionV2)
	case strings.TrimSpace(c.ExperimentReference) != "":
		return fmt.Errorf("certificate: v1 experiment_reference is not signed; re-issue as %s", VersionV2)
	case strings.TrimSpace(c.SignedAt) != "" && c.SignedAt != c.Assessment.SignedAt:
		return fmt.Errorf("certificate: v1 envelope signed_at is not signed; re-issue as %s", VersionV2)
	case c.CertificateID != signedCertificateID(c):
		return fmt.Errorf("certificate: v1 certificate_id is not derived from signed fields only")
	}
	return nil
}

// verifyV2 checks the signed payload that covers the assessment and the
// envelope, then requires the embedded page to be exactly what this certificate
// renders.
func verifyV2(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	return verifyEnvelopeSigned(c, pub, sig, canonicalV2)
}

// verifyV3 checks the ss-cert/v3 signed payload: v2's envelope signing over the
// v3 canonical assessment, then the same document and envelope integrity rules.
func verifyV3(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	return verifyEnvelopeSigned(c, pub, sig, canonicalV3)
}

// verifyV4 checks the ss-cert/v4 signed payload (v3 semantics) and the v4
// rendered layout: the stored page must be the exact v4 rendering, and the
// seal must display the signed values.
func verifyV4(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	return verifyEnvelopeSigned(c, pub, sig, canonicalV4)
}

// verifyV5 checks the v5 payload and, on top of the shared checks, that the
// document is present and that its seal still normalizes to the signed
// template hash. Editing seal text or a displayed value now fails.
func verifyV5(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	if err := verifyEnvelopeSigned(c, pub, sig, canonicalV5); err != nil {
		return err
	}
	if strings.TrimSpace(c.HTML) == "" {
		return fmt.Errorf("certificate: a %s certificate must carry its rendered document", VersionV5)
	}
	if len(c.SealTemplateSHA) != 64 {
		return fmt.Errorf("certificate: seal_template_sha256 is missing or malformed")
	}
	got, err := SealTemplateHash(c.HTML, c.Signature, c.CertificateID)
	if err != nil {
		return err
	}
	if got != c.SealTemplateSHA {
		return fmt.Errorf("certificate: the seal was altered after signing")
	}
	// The embedded certificate JSON is normalized out of the template (it
	// carries the signature), so it is bound separately: it must be this
	// certificate. Only the html field may differ, and that field is not part
	// of the signed payload.
	embedded := ExtractEmbeddedJSON([]byte(c.HTML))
	if len(embedded) == 0 {
		return fmt.Errorf("certificate: the seal carries no embedded certificate")
	}
	var inner Certificate
	if err := json.Unmarshal(embedded, &inner); err != nil {
		return fmt.Errorf("certificate: the embedded certificate is unreadable: %w", err)
	}
	wantPayload, err := SignedPayload(c)
	if err != nil {
		return err
	}
	gotPayload, err := SignedPayload(&inner)
	if err != nil {
		return fmt.Errorf("certificate: the embedded certificate does not match: %w", err)
	}
	if !bytes.Equal(wantPayload, gotPayload) {
		return fmt.Errorf("certificate: the embedded certificate does not match this one")
	}
	return nil
}

func verifyEnvelopeSigned(c *Certificate, pub ed25519.PublicKey, sig []byte, canonicalize func(*Certificate) ([]byte, error)) error {
	msg, err := canonicalize(c)
	if err != nil {
		return fmt.Errorf("certificate: canonicalize envelope: %w", err)
	}
	if !attest.VerifySig(pub, msg, sig) {
		return fmt.Errorf("certificate: signature invalid — assessment, envelope or signature was altered")
	}
	if got := documentSHA(c.HTML); got != c.Assessment.DocumentSHA {
		return fmt.Errorf("certificate: document hash mismatch — rendered body was altered")
	}
	if err := validateAssessment(c.Assessment); err != nil {
		return err
	}
	if err := validateEnvelope(c); err != nil {
		return err
	}
	// The seal block sits outside the document hash by construction (it holds
	// the signature, which cannot cover itself). v2 requires the stored page to
	// match this certificate's rendered seal to prevent tampering with displayed
	// identity/validity fields. For forward-compatible renderer improvements that
	// keep the signed body hash and all critical seal values intact, allow the
	// stored seal when it still displays the signed signature/certificate id/
	// validity/previous-link/key material.
	if strings.TrimSpace(c.HTML) != "" && c.HTML != HTML(c) {
		// The stored page may lag the renderer or the post-signing lifecycle
		// (revocation is rendered outside the seal): re-render and compare the
		// signed document hash. documentSHA ignores the seal and the
		// revocation block, so only genuine body edits fail here.
		if documentSHA(HTML(c)) != c.Assessment.DocumentSHA {
			return fmt.Errorf("certificate: rendered document does not match the sealed certificate — the seal block was altered")
		}
		if !sealDisplaysSignedValues(c) {
			return fmt.Errorf("certificate: rendered document does not match the sealed certificate — the seal block was altered")
		}
	}
	return nil
}

// validateAssessment rejects contradictory or impossible signed values. This is
// a fail-closed integrity check: a certificate must not attest to an internally
// inconsistent assessment.

func sealDisplaysSignedValues(c *Certificate) bool {
	if c == nil {
		return false
	}
	h := c.HTML
	if strings.TrimSpace(h) == "" {
		return false
	}
	seal := extractSealBlock(h)
	if seal == "" {
		return false
	}
	// The renderer HTML-escapes displayed text (an issuer may legitimately
	// contain &, <, > or quotes), so compare against the unescaped seal:
	// matching the raw value against escaped markup rejected every valid
	// certificate whose issuer had a special character.
	seal = html.UnescapeString(seal)
	// Critical signed/displayed values must remain present in stored seal.
	checks := []string{
		strings.TrimSpace(c.Signature),
		strings.TrimSpace(c.CertificateID),
		strings.TrimSpace(displayOrDash(c.Assessment.Issuer)),
	}
	if sa := strings.TrimSpace(displayTime(c.SignedAt)); sa != "" {
		checks = append(checks, sa)
	}
	if v := strings.TrimSpace(c.ValidityPeriod); v != "" {
		checks = append(checks, v)
	}
	if p := strings.TrimSpace(c.PreviousCertificateHash); p != "" {
		checks = append(checks, shortHex(p, 16))
	}
	if pk := strings.TrimSpace(c.PublicKey); pk != "" {
		checks = append(checks, groupHex(pk, 4))
	}
	for _, want := range checks {
		if want == "" {
			continue
		}
		if !strings.Contains(seal, want) {
			return false
		}
	}
	return true
}

// The parts of the seal that only exist after signing. They are normalized
// away before hashing: the signature is verified cryptographically on its own,
// the certificate id is derived from the signature, the QR carries both, and
// the embedded JSON is the certificate itself. Everything else in the seal
// (stamp, provenance, labels, layout) is bound by the v5 signature.
var (
	sealQRBlockRE   = regexp.MustCompile(`(?s)<p style="margin:8px 0 0;text-align:center"><img[^>]*alt="Verification QR"[^>]*>.*?</p>`)
	sealDataBlockRE = regexp.MustCompile(`(?s)<script[^>]*id="sift-certificate"[^>]*>.*?</script>`)
)

// sealTemplate is the normalized seal text: the signature and certificate id
// displays are replaced by fixed tokens, and the QR code and embedded JSON are
// removed.
func sealTemplate(page, signature, certificateID string) (string, error) {
	seal := extractSealBlock(page)
	if seal == "" {
		return "", errors.New("certificate: no seal block")
	}
	n := sealQRBlockRE.ReplaceAllString(seal, "")
	n = sealDataBlockRE.ReplaceAllString(n, "")
	if sig := strings.TrimSpace(signature); sig != "" {
		n = strings.ReplaceAll(n, sig, "SIGNATURE")
	}
	if id := strings.TrimSpace(certificateID); id != "" {
		n = strings.ReplaceAll(n, id, "ID")
	}
	return n, nil
}

// SealTemplateHash hashes the seal template of one page. v5 signs this hash,
// so any edit to the seal outside the unbound parts above fails verification.
func SealTemplateHash(page, signature, certificateID string) (string, error) {
	n, err := sealTemplate(page, signature, certificateID)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:]), nil
}

func extractSealBlock(html string) string {
	const open = `<div class="seal">`
	const close = `</div>`
	start := strings.Index(html, open)
	if start < 0 {
		return ""
	}
	rest := html[start:]
	depth := 0
	for i := 0; i < len(rest); i++ {
		if strings.HasPrefix(rest[i:], "<div") {
			depth++
		} else if strings.HasPrefix(rest[i:], close) {
			depth--
			if depth == 0 {
				return rest[:i+len(close)]
			}
			if depth < 0 {
				return ""
			}
		}
	}
	return ""
}
func validateAssessment(a Assessment) error {
	if strings.TrimSpace(a.Target) == "" {
		return fmt.Errorf("certificate: assessment target is empty")
	}
	if a.RiskScore < 0 || a.RiskScore > 100 {
		return fmt.Errorf("certificate: risk_score %d is outside 0..100", a.RiskScore)
	}
	if a.OWASPPass < 0 || a.OWASPPass > 10 {
		return fmt.Errorf("certificate: owasp_pass %d is outside 0..10", a.OWASPPass)
	}
	for name, n := range map[string]int{
		"critical": a.Counts.Critical,
		"high":     a.Counts.High,
		"medium":   a.Counts.Medium,
		"low":      a.Counts.Low,
		"info":     a.Counts.Info,
	} {
		if n < 0 {
			return fmt.Errorf("certificate: %s count %d is negative", name, n)
		}
	}
	derived := Counts{}
	for _, f := range a.Findings {
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical":
			derived.Critical++
		case "high":
			derived.High++
		case "medium":
			derived.Medium++
		case "low":
			derived.Low++
		default:
			derived.Info++
		}
	}
	if derived != a.Counts {
		return fmt.Errorf("certificate: severity counts do not match findings (counts %+v, findings %+v)", a.Counts, derived)
	}
	if a.DocumentSHA == "" || len(a.DocumentSHA) != 64 {
		return fmt.Errorf("certificate: document_sha is missing or malformed")
	}
	if _, err := hex.DecodeString(a.DocumentSHA); err != nil {
		return fmt.Errorf("certificate: document_sha is not hex: %w", err)
	}
	if err := validateAssessmentTiming(a); err != nil {
		return err
	}
	return nil
}

func parseAssessmentTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func validateAssessmentTiming(a Assessment) error {
	if strings.TrimSpace(a.Started) == "" || strings.TrimSpace(a.Ended) == "" {
		return fmt.Errorf("certificate: assessment timestamps are missing")
	}
	start, err := parseAssessmentTime(a.Started)
	if err != nil {
		return fmt.Errorf("certificate: started timestamp is invalid: %w", err)
	}
	end, err := parseAssessmentTime(a.Ended)
	if err != nil {
		return fmt.Errorf("certificate: ended timestamp is invalid: %w", err)
	}
	if end.Before(start) {
		return fmt.Errorf("certificate: ended timestamp is before started timestamp")
	}
	if strings.TrimSpace(a.Duration) == "" {
		return fmt.Errorf("certificate: duration is missing")
	}
	dur, err := time.ParseDuration(a.Duration)
	if err != nil {
		return fmt.Errorf("certificate: duration is invalid: %w", err)
	}
	if dur <= 0 {
		return fmt.Errorf("certificate: duration must be greater than zero")
	}
	// Duration must be consistent with the timestamps. Sub-second precision in
	// timestamps is preserved (RFC3339Nano) so fractional-second scans do not
	// fail validation due to second-level truncation.
	if got := end.Sub(start); got != dur {
		return fmt.Errorf("certificate: duration %s does not match timestamps (%s)", a.Duration, got)
	}
	return nil
}

func validateEnvelope(c *Certificate) error {
	if strings.TrimSpace(c.CertificateID) == "" {
		return fmt.Errorf("certificate: certificate_id is missing")
	}
	wantID := CertificateID(c)
	if c.CertificateID != wantID {
		return fmt.Errorf("certificate: certificate_id does not match certificate contents")
	}
	if c.PreviousCertificateHash != "" {
		if len(c.PreviousCertificateHash) != 64 {
			return fmt.Errorf("certificate: previous_certificate_hash is malformed")
		}
		if _, err := hex.DecodeString(c.PreviousCertificateHash); err != nil {
			return fmt.Errorf("certificate: previous_certificate_hash is not hex: %w", err)
		}
	}
	if c.Version == VersionV2 || c.Version == VersionV3 || c.Version == VersionV4 || c.Version == VersionV5 {
		// Both values are signed in v2/v3, so this is a consistency rule
		// rather than a security boundary: the seal and the assessment must
		// not claim two different signing times.
		if c.SignedAt != c.Assessment.SignedAt {
			return fmt.Errorf("certificate: signed_at does not match the assessment")
		}
	}
	return nil
}
