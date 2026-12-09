// Package certificate issues and verifies signed assessment certificates.
//
// A certificate is an English, self-contained attestation that a Sift
// security assessment ran against a target, what it found, and its overall
// grade/verdict. It is sealed with an Ed25519 signature over the canonical
// assessment JSON, and the signer's public key travels inside the certificate
// so anyone can verify it with this tool alone — no external service, no
// network, no shared secret.
//
// Cryptographic boundary: the signature covers the assessment JSON, which now
// includes DocumentSHA256 — the SHA-256 of the rendered certificate document
// body (the signature seal block is excluded). Thus both the assessment data
// AND its rendered presentation are cryptographically tamper-evident.
//
// Format: ss-cert/v1 and ss-cert/v2 (v2 also signs the envelope and binds
// the rendered seal; v1 certificates keep verifying as issued).
package certificate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/finding"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
	"github.com/asadbekabdulboqiyev/sift/internal/revocation"
	"github.com/asadbekabdulboqiyev/sift/internal/shared"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

// Version is the original ss-cert envelope format. This build issues VersionV3;
// v1 and v2 certificates are still accepted so documents already issued keep
// verifying.
const Version = "ss-cert/v1"

// VersionV2 signs the envelope as well as the assessment: validity, chain link,
// source reference, envelope signing time and signer key are covered by the
// signature, and the rendered seal must match the signed values exactly.
const VersionV2 = "ss-cert/v2"

// VersionV3 keeps v2's envelope signing and extends the assessment schema:
// findings may carry the full evidence tuple (URL, category, parameter, CWE,
// confidence, impact, remediation, PoC, references) that the scanner and
// template engines produce, and findings are canonicalized with a total
// ordering so two equivalent finding sets always sign the same bytes. The
// extra fields are omitempty, but v3 exists because an older verifier would
// drop them while re-canonicalizing and report "signature invalid" instead of
// "unsupported version".
const VersionV3 = "ss-cert/v3"

// Finding is one assessed defect. The fields after Evidence are ss-cert/v3
// additions: they carry what the scanner and template engines actually
// produced, and are omitted when empty so v1/v2 canonical payloads are
// byte-identical.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // critical, high, medium, low, info
	Title    string `json:"title"`
	Evidence string `json:"evidence,omitempty"`

	URL         string   `json:"url,omitempty"`
	Category    string   `json:"category,omitempty"`
	Parameter   string   `json:"parameter,omitempty"`
	CWE         string   `json:"cwe,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Impact      string   `json:"impact,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	PoC         string   `json:"poc,omitempty"`
	References  []string `json:"references,omitempty"`
}

// Canonical converts a certificate finding into the shared model. Only the
// fields this legacy shape carries are set; canonical-only fields stay at
// their zero values. The signed assessment payload keeps its exact JSON form.
func (f Finding) Canonical() finding.Finding {
	// Category, Parameter, PoC and References have no shared-model field;
	// they stay in the signed certificate JSON only.
	return finding.Finding{
		ID:          f.ID,
		Severity:    f.Severity,
		Title:       f.Title,
		Evidence:    f.Evidence,
		Location:    f.URL,
		CWE:         f.CWE,
		Confidence:  finding.Confidence(f.Confidence),
		Impact:      f.Impact,
		Remediation: f.Remediation,
	}
}

// ToCanonical is the function form of Finding.Canonical.
func ToCanonical(f Finding) finding.Finding { return f.Canonical() }

// FromCanonical converts a shared finding back into the certificate shape.
func FromCanonical(f finding.Finding) Finding {
	return Finding{
		ID:          f.ID,
		Severity:    f.Severity,
		Title:       f.Title,
		Evidence:    f.Evidence,
		URL:         f.Location,
		CWE:         f.CWE,
		Confidence:  string(f.Confidence),
		Impact:      f.Impact,
		Remediation: f.Remediation,
	}
}

// ComplianceResult maps one framework control to pass/fail.
type ComplianceResult struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	Status    string `json:"status"` // PASS / FAIL / NOT TESTED
}

// Counts is the severity histogram of all findings.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Assessment is the signed payload of a certificate. Only structs and slices
// are used (no maps) so JSON encoding is deterministic across runs.
type Assessment struct {
	// Tool identifies the issuing build.
	Tool        string `json:"tool"`
	ToolVersion string `json:"tool_version"`
	// Target and scope.
	Target   string `json:"target"`
	Scope    string `json:"scope"`
	Started  string `json:"started"`
	Ended    string `json:"ended"`
	Duration string `json:"duration"`
	// Outcome.
	RiskScore int    `json:"risk_score"`
	Grade     string `json:"grade"`
	Verdict   string `json:"verdict"`
	Counts    Counts `json:"counts"`
	OWASPPass int    `json:"owasp_pass"`
	// Profile names what was assessed ("templates" for a template-engine
	// run). Empty means a pentest report, the pre-v3 default, so existing
	// certificates keep their exact bytes.
	Profile     string             `json:"profile,omitempty"`
	Findings    []Finding          `json:"findings,omitempty"`
	Compliance  []ComplianceResult `json:"compliance,omitempty"`
	Covered     []string           `json:"covered,omitempty"` // scanner families that ran
	DocumentSHA string             `json:"document_sha"`      // sha256 of rendered document body (seal excluded)
	// Issuance.
	Issuer   string `json:"issuer"`
	SignedAt string `json:"signed_at"`
}

// Certificate is the sealed envelope: a signed assessment plus the signer's
// public key, so the file verifies by itself. HTML carries the full rendered
// document (signature seal included) for display/printing.
//
// Hash chain: CertificateID is a unique per-certificate identifier and
// PreviousCertificateHash binds this certificate to the one issued before it.
// Verify checks ONE certificate and cannot see a missing neighbour: use
// VerifyChain on an ordered history (oldest first) to detect a removed,
// re-ordered or truncated certificate. A single certificate carries no proof
// that the rest of the history was presented.
type Certificate struct {
	Assessment              Assessment `json:"assessment"`
	Signature               string     `json:"signature"`  // hex Ed25519 over the signed payload (v1: assessment, v2: assessment + envelope)
	PublicKey               string     `json:"public_key"` // hex Ed25519 signer public key
	SignedAt                string     `json:"signed_at"`
	Version                 string     `json:"version"`                   // ss-cert/v1 or ss-cert/v2
	HTML                    string     `json:"html"`                      // full rendered document (signature seal included)
	CertificateID           string     `json:"certificate_id"`            // unique per-certificate id
	PreviousCertificateHash string     `json:"previous_certificate_hash"` // sha256 of previous certificate JSON
	ExperimentReference     string     `json:"experiment_reference"`      // source experiment/run id this cert attests to
	ValidityPeriod          string     `json:"validity_period"`           // e.g. "90 days"
	VerifyURL               string     `json:"verify_url,omitempty"`      // live verification URL (when available)
	Organization            string     `json:"organization,omitempty"`
	// Transparency is an unsigned, portable proof that this certificate is in
	// the transparency log. It is excluded from the signed payload, so it can
	// be attached after signing without invalidating the seal, and a recipient
	// with no access to the log can still verify the inclusion proof offline.
	Transparency *translog.Bundle `json:"transparency,omitempty"`
	// Revocation is an unsigned, issuer-signed statement that this certificate
	// is no longer valid, optionally with a proof that it is logged. Like the
	// transparency bundle it is outside the signed payload: a revocation is
	// only known after issuance.
	Revocation *revocation.Proof `json:"revocation,omitempty"`
	// IssuerStatement is an unsigned copy of the signed statement that explains
	// the signer key (its sequence, status and validity window). Like the other
	// post-signing proofs it lives outside the signed payload, so attaching it
	// never invalidates the seal.
	IssuerStatement *issuer.Statement `json:"issuer_statement,omitempty"`
}

// NewFromPentest builds an Assessment from a pentest report's summary fields.
// Callers fill in the scanner-specific slices before calling Sign.
func NewFromPentest(target, scope, issuer, toolVersion string, risk int, grade, verdict string,
	counts Counts, owaspPass int, started, ended, duration string) Assessment {
	return Assessment{
		Tool:        "Sift",
		ToolVersion: toolVersion,
		Target:      target,
		Scope:       scope,
		Started:     started,
		Ended:       ended,
		Duration:    duration,
		RiskScore:   risk,
		Grade:       grade,
		Verdict:     verdict,
		Counts:      counts,
		OWASPPass:   owaspPass,
		Issuer:      issuer,
		SignedAt:    time.Now().UTC().Format(time.RFC3339),
	}
}

// ValidateAssessmentInput checks that an assessment is internally consistent and
// safe to sign. It rejects contradictory metrics and impossible timing values so
// certificates fail closed instead of attesting fabricated or incoherent state.
func ValidateAssessmentInput(a Assessment) error {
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
	if err := validateAssessmentTiming(a); err != nil {
		return err
	}
	return nil
}

// canonical returns the deterministic JSON bytes to sign. Struct field order
// is fixed by the type declaration, so this is stable across runs and builds.
// Slices are copied before sorting so the caller's assessment is not mutated
// (slice headers are passed by value, but the backing arrays are shared).
func canonical(a Assessment) ([]byte, error) {
	a.Findings = sortedFindingsLegacy(a.Findings)
	a.Compliance = sortedCompliance(a.Compliance)
	a.Covered = sortedCovered(a.Covered)
	return json.Marshal(a)
}

// canonicalV3Assessment is the ss-cert/v3 canonical assessment. It keeps the
// v1/v2 field encoding but orders findings totally (severity, id, title, URL,
// evidence, parameter), so two certificates describing the same finding set in
// a different order sign identical bytes.
func canonicalV3Assessment(a Assessment) ([]byte, error) {
	a.Findings = sortedFindingsTotal(a.Findings)
	a.Compliance = sortedCompliance(a.Compliance)
	a.Covered = sortedCovered(a.Covered)
	return json.Marshal(a)
}

// sortedFindingsLegacy is the v1/v2 ordering: severity, then id, stable. Do not
// change it: existing certificates signed these exact bytes.
func sortedFindingsLegacy(in []Finding) []Finding {
	findings := make([]Finding, len(in))
	copy(findings, in)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
		}
		return findings[i].ID < findings[j].ID
	})
	return findings
}

// sortedFindingsTotal is the v3 ordering: a deterministic total order over the
// signed fields.
func sortedFindingsTotal(in []Finding) []Finding {
	findings := make([]Finding, len(in))
	copy(findings, in)
	sort.SliceStable(findings, func(i, j int) bool {
		x, y := findings[i], findings[j]
		if rx, ry := severityRank(x.Severity), severityRank(y.Severity); rx != ry {
			return rx < ry
		}
		for _, pair := range [][2]string{
			{x.ID, y.ID}, {x.Title, y.Title}, {x.URL, y.URL},
			{x.Evidence, y.Evidence}, {x.Parameter, y.Parameter},
		} {
			if pair[0] != pair[1] {
				return pair[0] < pair[1]
			}
		}
		return false
	})
	return findings
}

func sortedCompliance(in []ComplianceResult) []ComplianceResult {
	compliance := make([]ComplianceResult, len(in))
	copy(compliance, in)
	sort.SliceStable(compliance, func(i, j int) bool {
		if compliance[i].Framework != compliance[j].Framework {
			return compliance[i].Framework < compliance[j].Framework
		}
		return compliance[i].ID < compliance[j].ID
	})
	return compliance
}

func sortedCovered(in []string) []string {
	covered := make([]string, len(in))
	copy(covered, in)
	sort.Strings(covered)
	return covered
}

// severityRank orders severities most-to-least for stable sorting.
//
// It delegates to shared.FindingSortKey, which preserves this exact ordering
// (including the lack of whitespace trimming): canonical() feeds a signed JSON
// document, so changing the key would change the signature of existing
// certificates. Do not fold this into the audit scorer's SeverityRank.
func severityRank(s string) int {
	return shared.FindingSortKey(s)
}

// stripSeal removes the signature seal block from rendered HTML so the hash is
// computed over the document body only (the seal content — signature value,
// public key — is intentionally outside the cryptographic boundary to avoid a
// circular dependency: signature covers document, document displays signature).
func stripSeal(html string) string {
	const open = `<div class="seal">`
	const close = `</div>`
	start := strings.Index(html, open)
	if start < 0 {
		return html
	}
	rest := html[start:]
	// The seal block contains nested <div> elements. Find the matching closing
	// tag for the seal container itself so the surrounding document remains in
	// the cryptographic boundary.
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch {
		case strings.HasPrefix(rest[i:], "<div"):
			depth++
		case strings.HasPrefix(rest[i:], close):
			depth--
			if depth == 0 {
				return html[:start] + rest[i+len(close):]
			}
			if depth < 0 {
				return html[:start]
			}
		}
	}
	return html[:start]
}

// documentSHA returns the SHA-256 hex of the rendered document body, with the
// signature seal block excluded.
func documentSHA(html string) string {
	sum := sha256.Sum256([]byte(stripSeal(html)))
	return hex.EncodeToString(sum[:])
}

// Sign seals an assessment with the keypair and returns a self-verifying
// ss-cert/v1 Certificate. boundHTML is the rendered document body whose SHA-256
// is bound into the signed assessment (DocumentSHA). The seal block is excluded
// from the hash, so the caller may render the final seal afterward.
//
// Deprecated: v1 leaves the envelope (validity, previous link, source
// reference, envelope signing time) outside the signature. Use Issue or SignV2
// for new certificates.
func Sign(kp *attest.Keypair, a Assessment, boundHTML string) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	if err := rejectV3FindingFields(a.Findings, Version); err != nil {
		return nil, err
	}
	a.DocumentSHA = documentSHA(boundHTML)
	msg, err := canonical(a)
	if err != nil {
		return nil, fmt.Errorf("certificate: canonicalize assessment: %w", err)
	}
	sig, err := attest.Sign(kp, msg)
	if err != nil {
		return nil, fmt.Errorf("certificate: sign: %w", err)
	}
	return &Certificate{
		Assessment: a,
		Signature:  hex.EncodeToString(sig),
		PublicKey:  hex.EncodeToString(kp.Public),
		SignedAt:   a.SignedAt,
		Version:    Version,
		HTML:       boundHTML,
	}, nil
}

// Envelope carries the certificate fields that ss-cert/v2 signs together with
// the assessment. In v1 these lived only in the envelope, outside the
// signature: changing the validity, the chain link or the source reference and
// then recomputing the derived certificate id produced a certificate that still
// verified. v2 makes them signed facts.
type Envelope struct {
	// SignedAt is the envelope signing time. Empty means the assessment's
	// SignedAt, which is what v1 did implicitly.
	SignedAt string
	// ValidityPeriod is the human-readable validity shown in the seal and PDF.
	ValidityPeriod string
	// PreviousCertificateHash links this certificate to the one before it.
	PreviousCertificateHash string
	// ExperimentReference names the source experiment/run.
	ExperimentReference string
}

// SignV2 seals an assessment together with its envelope (ss-cert/v2).
//
// The signed payload is the canonical assessment plus the envelope fields and
// the signer's public key, so the rendered seal — issuer, fingerprint, sealed
// time, validity, previous link — describes signed values rather than fields a
// holder can edit. boundHTML is the rendered document body whose SHA-256 is
// bound into the assessment (DocumentSHA); the seal block stays outside that
// hash so the real signature can be rendered into it afterward.
func SignV2(kp *attest.Keypair, a Assessment, boundHTML string, env Envelope) (*Certificate, error) {
	// v2 is the frozen schema: findings carrying v3-only fields would sign
	// bytes that older verifiers cannot reconstruct. Refuse instead of
	// emitting a certificate that only this build accepts.
	if err := rejectV3FindingFields(a.Findings, VersionV2); err != nil {
		return nil, err
	}
	return signEnvelope(kp, a, boundHTML, env, VersionV2, canonicalV2)
}

// rejectV3FindingFields refuses to sign v3-only finding data into an older
// format: an older verifier would drop the fields and report a signature
// mismatch instead of an unsupported version.
func rejectV3FindingFields(findings []Finding, version string) error {
	for _, f := range findings {
		if f.URL != "" || f.Category != "" || f.Parameter != "" || f.CWE != "" ||
			f.Confidence != "" || f.Impact != "" || f.Remediation != "" || f.PoC != "" || len(f.References) > 0 {
			return fmt.Errorf("certificate: finding %s carries fields newer than %s; re-issue as %s", f.ID, version, VersionV3)
		}
	}
	return nil
}

// SignV3 seals an assessment together with its envelope as ss-cert/v3: the
// same envelope signing as v2 over the v3 canonical assessment (full finding
// evidence tuple, total finding ordering).
func SignV3(kp *attest.Keypair, a Assessment, boundHTML string, env Envelope) (*Certificate, error) {
	return signEnvelope(kp, a, boundHTML, env, VersionV3, canonicalV3)
}

func signEnvelope(kp *attest.Keypair, a Assessment, boundHTML string, env Envelope, version string, canonicalize func(*Certificate) ([]byte, error)) (*Certificate, error) {
	if kp == nil || len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("certificate: signing requires a valid Ed25519 private key")
	}
	a.DocumentSHA = documentSHA(boundHTML)
	signedAt := strings.TrimSpace(env.SignedAt)
	if signedAt == "" {
		signedAt = a.SignedAt
	}
	c := &Certificate{
		Assessment:              a,
		PublicKey:               hex.EncodeToString(kp.Public),
		SignedAt:                signedAt,
		Version:                 version,
		HTML:                    boundHTML,
		PreviousCertificateHash: env.PreviousCertificateHash,
		ExperimentReference:     env.ExperimentReference,
		ValidityPeriod:          env.ValidityPeriod,
	}
	msg, err := canonicalize(c)
	if err != nil {
		return nil, fmt.Errorf("certificate: canonicalize envelope: %w", err)
	}
	sig, err := attest.Sign(kp, msg)
	if err != nil {
		return nil, fmt.Errorf("certificate: sign: %w", err)
	}
	c.Signature = hex.EncodeToString(sig)
	return c, nil
}

// canonicalV2 is the ss-cert/v2 signed payload: the canonical assessment plus
// every envelope field that the rendered document displays. Marshaling a
// json.RawMessage keeps the assessment's canonical byte form (sorted findings,
// compliance and coverage) instead of re-encoding it with map ordering.
func canonicalV2(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	assessment, err := canonical(c.Assessment)
	if err != nil {
		return nil, err
	}
	return canonicalEnvelope(c, assessment)
}

// canonicalV3 is the ss-cert/v3 signed payload: the same envelope fields as v2
// over the v3 canonical assessment.
func canonicalV3(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	assessment, err := canonicalV3Assessment(c.Assessment)
	if err != nil {
		return nil, err
	}
	return canonicalEnvelope(c, assessment)
}

// canonicalEnvelope marshals the signed envelope around an already-canonical
// assessment. json.RawMessage keeps the assessment's exact byte form.
func canonicalEnvelope(c *Certificate, assessment []byte) ([]byte, error) {
	return json.Marshal(struct {
		Version                 string          `json:"version"`
		SignedAt                string          `json:"signed_at"`
		ValidityPeriod          string          `json:"validity_period"`
		PreviousCertificateHash string          `json:"previous_certificate_hash"`
		ExperimentReference     string          `json:"experiment_reference"`
		PublicKey               string          `json:"public_key"`
		Assessment              json.RawMessage `json:"assessment"`
	}{
		Version:                 c.Version,
		SignedAt:                c.SignedAt,
		ValidityPeriod:          c.ValidityPeriod,
		PreviousCertificateHash: c.PreviousCertificateHash,
		ExperimentReference:     c.ExperimentReference,
		PublicKey:               c.PublicKey,
		Assessment:              assessment,
	})
}

// SignedPayload returns the exact canonical bytes the certificate signature
// covers. A transparency anchor should commit to this rather than to the file
// bytes: it is identical no matter how the certificate was serialized, so a
// re-indented or re-wrapped copy still matches.
func SignedPayload(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	switch c.Version {
	case Version:
		return canonical(c.Assessment)
	case VersionV2:
		return canonicalV2(c)
	case VersionV3:
		return canonicalV3(c)
	default:
		return nil, fmt.Errorf("certificate: unsupported version %q", c.Version)
	}
}

// Verify checks the certificate's Ed25519 signature over its signed payload,// recomputes the document SHA-256 from the embedded HTML, and validates that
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

	switch c.Version {
	case Version:
		return verifyV1(c, pub, sig)
	case VersionV2:
		return verifyV2(c, pub, sig)
	case VersionV3:
		return verifyV3(c, pub, sig)
	default:
		return fmt.Errorf("certificate: unsupported version %q", c.Version)
	}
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
	if c.Version == VersionV2 || c.Version == VersionV3 {
		// Both values are signed in v2/v3, so this is a consistency rule
		// rather than a security boundary: the seal and the assessment must
		// not claim two different signing times.
		if c.SignedAt != c.Assessment.SignedAt {
			return fmt.Errorf("certificate: signed_at does not match the assessment")
		}
	}
	return nil
}

// CertificateID derives a deterministic, tamper-evident identifier from the
// certificate's signed and envelope material. It is verifiable from the
// certificate itself.
//
//nolint:revive // Renaming this exported function would break the public API.
func CertificateID(c *Certificate) string {
	if c == nil {
		return ""
	}
	h := sha256.Sum256([]byte(c.Signature + "\x00" + c.PublicKey + "\x00" + c.Assessment.SignedAt + "\x00" + c.Assessment.Target + "\x00" + c.PreviousCertificateHash + "\x00" + c.ExperimentReference + "\x00" + c.ValidityPeriod))
	return "ss-cert-" + hex.EncodeToString(h[:])[:16]
}

// signedCertificateID derives the identifier from signed material only. v1
// signed the assessment, so envelope-only edits cannot change this value; v2
// signed the envelope as well, so its three envelope fields are signed input.
// Keep the two derivations distinct rather than changing CertificateID itself:
// stored v1/v2 ids were computed with the historical formula and must keep
// verifying unchanged.
func signedCertificateID(c *Certificate) string {
	if c == nil {
		return ""
	}
	input := c.Signature + "\x00" + c.PublicKey + "\x00" + c.Assessment.SignedAt + "\x00" + c.Assessment.Target
	if c.Version == VersionV2 || c.Version == VersionV3 {
		input += "\x00" + c.PreviousCertificateHash + "\x00" + c.ExperimentReference + "\x00" + c.ValidityPeriod
	} else {
		// The historical v1 formula always appended three NUL-delimited
		// envelope fields. With empty fields that is three trailing
		// separators; keep the byte layout so bare v1 ids verify unchanged.
		input += "\x00\x00\x00"
	}
	h := sha256.Sum256([]byte(input))
	return "ss-cert-" + hex.EncodeToString(h[:])[:16]
}

// CertificateHash returns the sha256 of the stored JSON bytes of c. This is the
// value issuers put into the next certificate's PreviousCertificateHash field.
//
//nolint:revive // Renaming this exported function would break the public API.
func CertificateHash(c *Certificate) (string, error) {
	if c == nil {
		return "", fmt.Errorf("certificate: nil certificate")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("certificate: marshal certificate: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyChain verifies every certificate and then checks the hash chain over
// an ordered history, oldest first. It is the multi-certificate check that
// Verify (a single-certificate check) cannot perform: a removed, re-ordered or
// truncated link is reported here, not by Verify on one surviving document.
//
// The first certificate must be the genesis entry (no previous link), so a
// truncated history cannot be passed off as a complete one. Pass nil/empty for
// an empty history: that verifies trivially.
func VerifyChain(certs []*Certificate) error {
	if len(certs) == 0 {
		return nil
	}
	for i, c := range certs {
		if c == nil {
			return fmt.Errorf("certificate: chain[%d]: nil certificate", i)
		}
		if err := Verify(c); err != nil {
			return fmt.Errorf("certificate: chain[%d]: %w", i, err)
		}
		if i == 0 {
			if strings.TrimSpace(c.PreviousCertificateHash) != "" {
				return fmt.Errorf("certificate: chain[0] is not the genesis certificate (previous link is set)")
			}
			continue
		}
		//nolint:gosec // G602: index is guarded by the `if i == 0 { continue }` above.
		want, err := CertificateHash(certs[i-1])
		if err != nil {
			return fmt.Errorf("certificate: chain[%d]: hash predecessor: %w", i, err)
		}
		if c.PreviousCertificateHash != want {
			return fmt.Errorf("certificate: chain[%d] does not follow chain[%d]: previous hash mismatch", i, i-1)
		}
	}
	return nil
}

// VerifyBytes parses a JSON certificate and verifies it.
func VerifyBytes(data []byte) (*Certificate, error) {
	var c Certificate
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("certificate: parse: %w", err)
	}
	if err := Verify(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// TrustCheck is the answer to the question Verify cannot answer on its own:
// who issued this certificate?
//
// A certificate carries the public key that signed it, so a passing signature
// proves the document is self-consistent and nothing more — anyone can mint a
// keypair and seal any assessment. Status reports whether the signer is one the
// verifier chose to accept.
type TrustCheck struct {
	// Status is pinned, unpinned, untrusted or missing.
	Status attest.IssuerTrust
	// Label is the trust-store label of the signer, when pinned.
	Label string
	// Key is the signer public key as lowercase hex, echoed for the report.
	Key string
}

// Trusted reports whether the signer was positively established.
func (t TrustCheck) Trusted() bool { return t.Status.Trusted() }

// Fingerprint renders the signer key in the grouped form printed on documents.
func (t TrustCheck) Fingerprint() string { return attest.FingerprintHex(t.Key) }

// VerifyWithTrust verifies c and then establishes whether its signer is
// accepted by store.
//
// The two questions are kept separate on purpose:
//
//   - store == nil — the signature is checked and Status is unpinned. This is
//     the historical behaviour, so existing callers and certificates keep
//     working; the report simply stops implying an identity it cannot prove.
//   - store != nil — a signer that is not in the store fails verification, even
//     when every byte of the certificate is internally consistent.
//   - requireAnchor turns "no store configured" into a failure.
//
// A returned error never hides the trust verdict: the TrustCheck is populated
// before verification runs, so a rejection report can name the claimed signer.
func VerifyWithTrust(c *Certificate, store *attest.TrustStore, requireAnchor bool) (TrustCheck, error) {
	if c == nil {
		return TrustCheck{Status: attest.IssuerMissing}, fmt.Errorf("certificate: nil certificate")
	}

	check := TrustCheck{Key: strings.ToLower(strings.TrimSpace(c.PublicKey))}
	switch {
	case check.Key == "":
		check.Status = attest.IssuerMissing
	case store == nil:
		check.Status = attest.IssuerUnpinned
	default:
		// A statement-pinned key is only accepted for signatures made inside
		// its validity window, so evaluate the store at the certificate's own
		// signing time. A hand-pinned key has no window and is unaffected.
		at := time.Now()
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(c.SignedAt)); err == nil {
			at = ts
		}
		if entry, ok := store.LookupAt(check.Key, at); ok {
			check.Status = attest.IssuerPinned
			check.Label = entry.Label
		} else {
			check.Status = attest.IssuerUntrusted
		}
	}

	if err := Verify(c); err != nil {
		return check, err
	}

	switch {
	case check.Status == attest.IssuerMissing:
		return check, fmt.Errorf("certificate: the envelope carries no signer key, so no issuer can be established")
	case check.Status == attest.IssuerUntrusted:
		return check, fmt.Errorf("certificate: signer %s is not in the trust store (%d accepted issuers)",
			check.Fingerprint(), store.Len())
	case check.Status == attest.IssuerUnpinned && requireAnchor:
		return check, fmt.Errorf("certificate: signer %s is unpinned and a trust anchor is required",
			check.Fingerprint())
	}
	return check, nil
}

// VerifyBytesWithTrust parses a JSON certificate, verifies it, and checks its
// signer against store.
func VerifyBytesWithTrust(data []byte, store *attest.TrustStore, requireAnchor bool) (*Certificate, TrustCheck, error) {
	var c Certificate
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, TrustCheck{Status: attest.IssuerMissing}, fmt.Errorf("certificate: parse: %w", err)
	}
	check, err := VerifyWithTrust(&c, store, requireAnchor)
	if err != nil {
		return nil, check, err
	}
	return &c, check, nil
}

// MarshalJSON writes the certificate as JSON.
func (c *Certificate) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Assessment              Assessment        `json:"assessment"`
		Signature               string            `json:"signature"`
		PublicKey               string            `json:"public_key"`
		SignedAt                string            `json:"signed_at"`
		Version                 string            `json:"version"`
		HTML                    string            `json:"html"`
		CertificateID           string            `json:"certificate_id"`
		PreviousCertificateHash string            `json:"previous_certificate_hash"`
		ExperimentReference     string            `json:"experiment_reference"`
		ValidityPeriod          string            `json:"validity_period"`
		Transparency            *translog.Bundle  `json:"transparency,omitempty"`
		Revocation              *revocation.Proof `json:"revocation,omitempty"`
		IssuerStatement         *issuer.Statement `json:"issuer_statement,omitempty"`
	}{
		Assessment:              c.Assessment,
		Signature:               c.Signature,
		PublicKey:               c.PublicKey,
		SignedAt:                c.SignedAt,
		Version:                 c.Version,
		HTML:                    c.HTML,
		CertificateID:           c.CertificateID,
		PreviousCertificateHash: c.PreviousCertificateHash,
		ExperimentReference:     c.ExperimentReference,
		ValidityPeriod:          c.ValidityPeriod,
		Transparency:            c.Transparency,
		Revocation:              c.Revocation,
		IssuerStatement:         c.IssuerStatement,
	})
}
