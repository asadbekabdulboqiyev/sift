package certificate

// v6.go - ss-cert/v6: the institutional certificate payload.
//
// v6 keeps v5's signed envelope fields (including the seal template hash) and
// adds one signed "institutional" block: X.500 issuer identity, an RFC 4122
// serial, the subject URI with its resolved IP and TLS fingerprint, the
// validity window, the assessment mode, an overall assurance grade, the
// regulatory compliance matrix, quorum officer sign-off fingerprints and the
// Merkle root of the attested evidence.
//
// Backward compatibility: the block lives in its own struct and every older
// canonical function ignores it, so v1-v5 payloads and signatures are byte
// for byte unchanged.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// Assessment modes (signed).
const (
	ModeActive      = "active"
	ModeReadOnly    = "read-only-bas"
	ModeLoadPentest = "load+pentest"
)

// IssuerDN is the X.500 distinguished name of the issuing authority.
type IssuerDN struct {
	CN string `json:"cn"`
	O  string `json:"o,omitempty"`
	OU string `json:"ou,omitempty"`
	C  string `json:"c,omitempty"`
}

// String renders the DN in the conventional openSSL order.
func (d IssuerDN) String() string {
	var parts []string
	for _, p := range [][2]string{{"CN", d.CN}, {"O", d.O}, {"OU", d.OU}, {"C", d.C}} {
		if v := strings.TrimSpace(p[1]); v != "" {
			parts = append(parts, p[0]+"="+v)
		}
	}
	return strings.Join(parts, ", ")
}

// ControlStatus is one row of the regulatory compliance matrix.
type ControlStatus struct {
	Framework string `json:"framework"` // ISO/IEC 27001:2022, PCI-DSS v4.0, OWASP ASVS 4.0, O'RQ-547
	ID        string `json:"id"`
	Title     string `json:"title"`
	Status    string `json:"status"` // PASS | FAIL | NOT_TESTED
	Evidence  string `json:"evidence,omitempty"`
}

// OfficerSignoff is one quorum officer's approval fingerprint. KeyID is the
// hex SHA-256 fingerprint of the officer's Ed25519 public key; the private key
// never leaves the officer.
type OfficerSignoff struct {
	Officer  string `json:"officer"`
	KeyID    string `json:"key_id"`
	SignedAt string `json:"signed_at"`
}

// Institutional is the ss-cert/v6 signed block.
type Institutional struct {
	SerialNumber     string           `json:"serial_number"` // RFC 4122 UUID (or 32+ hex chars)
	IssuerDN         IssuerDN         `json:"issuer_dn"`
	SubjectURI       string           `json:"subject_uri"`
	ResolvedIP       string           `json:"resolved_ip,omitempty"`
	TLSFingerprint   string           `json:"tls_fingerprint,omitempty"`
	NotBefore        string           `json:"not_before"`      // RFC 3339
	NotAfter         string           `json:"not_after"`       // RFC 3339
	Mode             string           `json:"mode"`            // active | read-only-bas | load+pentest
	AssuranceGrade   string           `json:"assurance_grade"` // A+ A B C D F
	ComplianceMatrix []ControlStatus  `json:"compliance_matrix,omitempty"`
	QuorumSignoffs   []OfficerSignoff `json:"quorum_signoffs,omitempty"`
	MerkleRoot       string           `json:"merkle_root,omitempty"`
}

var (
	serialUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe        = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// EnsureSerial assigns a deterministic RFC 4122 UUID (version 5, SHA-256 based
// name space) when the caller has not set one, so a re-issued certificate for
// the same target and signing time keeps the same serial and two different
// certificates never share one.
func (in *Institutional) EnsureSerial(seed string) {
	if in == nil || strings.TrimSpace(in.SerialNumber) != "" {
		return
	}
	h := sha256.Sum256([]byte("sift-cert-serial\x00" + seed))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	in.SerialNumber = fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// AssuranceGrade maps the measured risk score to an institutional grade.
// It is a presentation of signed data: the risk score itself is signed.
func AssuranceGrade(risk int) string {
	switch {
	case risk <= 5:
		return "A+"
	case risk <= 15:
		return "A"
	case risk <= 30:
		return "B"
	case risk <= 50:
		return "C"
	case risk <= 75:
		return "D"
	default:
		return "F"
	}
}

// MerkleRoot computes an RFC 6962-style binary Merkle root over the leaves
// (each leaf hashed with the 0x00 prefix, each internal node with 0x01, the
// last node promoted when a level has an odd count). An empty leaf set has the
// root of the empty tree, SHA-256("").
func MerkleRoot(leaves [][]byte) string {
	if len(leaves) == 0 {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:])
	}
	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		sum := sha256.Sum256(append([]byte{0x00}, l...))
		level[i] = sum[:]
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			sum := sha256.Sum256(append(append([]byte{0x01}, level[i]...), level[i+1]...))
			next = append(next, sum[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0])
}

// EvidenceMerkleRoot is the Merkle root over the attested evidence: the
// canonical assessment plus one leaf per finding.
func EvidenceMerkleRoot(a Assessment) (string, error) {
	canon, err := canonicalV3Assessment(a)
	if err != nil {
		return "", err
	}
	leaves := [][]byte{canon}
	for _, f := range sortedFindingsTotal(a.Findings) {
		raw, err := json.Marshal(f)
		if err != nil {
			return "", err
		}
		leaves = append(leaves, raw)
	}
	return MerkleRoot(leaves), nil
}

// sortedSignoffs is the deterministic order of quorum sign-offs (officer, then
// key id) so two certificates describing the same approvals sign identical
// bytes.
func sortedSignoffs(in []OfficerSignoff) []OfficerSignoff {
	out := make([]OfficerSignoff, len(in))
	copy(out, in)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Officer != out[j].Officer {
			return out[i].Officer < out[j].Officer
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

func sortedControls(in []ControlStatus) []ControlStatus {
	out := make([]ControlStatus, len(in))
	copy(out, in)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Framework != out[j].Framework {
			return out[i].Framework < out[j].Framework
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func normalizedInstitutional(in *Institutional) Institutional {
	inst := Institutional{}
	if in != nil {
		inst = *in
	}
	inst.QuorumSignoffs = sortedSignoffs(inst.QuorumSignoffs)
	inst.ComplianceMatrix = sortedControls(inst.ComplianceMatrix)
	return inst
}

// canonicalV6 is the ss-cert/v6 signed payload: v5's envelope plus the
// normalized institutional block and the v3 canonical assessment.
func canonicalV6(c *Certificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	assessment, err := canonicalV3Assessment(c.Assessment)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Version                 string          `json:"version"`
		SignedAt                string          `json:"signed_at"`
		ValidityPeriod          string          `json:"validity_period"`
		PreviousCertificateHash string          `json:"previous_certificate_hash"`
		ExperimentReference     string          `json:"experiment_reference"`
		PublicKey               string          `json:"public_key"`
		VerifyURL               string          `json:"verify_url"`
		Organization            string          `json:"organization"`
		SealTemplateSHA         string          `json:"seal_template_sha256"`
		Institutional           Institutional   `json:"institutional"`
		Assessment              json.RawMessage `json:"assessment"`
	}{
		Version:                 c.Version,
		SignedAt:                c.SignedAt,
		ValidityPeriod:          c.ValidityPeriod,
		PreviousCertificateHash: c.PreviousCertificateHash,
		ExperimentReference:     c.ExperimentReference,
		PublicKey:               c.PublicKey,
		VerifyURL:               c.VerifyURL,
		Organization:            c.Organization,
		SealTemplateSHA:         c.SealTemplateSHA,
		Institutional:           normalizedInstitutional(c.Institutional),
		Assessment:              assessment,
	})
}

// SignV6 seals an assessment as ss-cert/v6 with the institutional block.
func SignV6(kp *attest.Keypair, a Assessment, boundHTML string, env Envelope, inst Institutional) (*Certificate, error) {
	env.Institutional = &inst
	return signEnvelope(kp, a, boundHTML, env, VersionV6, canonicalV6)
}

// ValidateInstitutional rejects malformed or contradictory v6 fields. It is
// fail-closed: an institutional certificate must not attest to an impossible
// identity, window or matrix.
func ValidateInstitutional(in *Institutional) error {
	if in == nil {
		return fmt.Errorf("certificate: %s requires the institutional block", VersionV6)
	}
	serial := strings.TrimSpace(in.SerialNumber)
	if serial == "" {
		return fmt.Errorf("certificate: institutional serial number is required")
	}
	if !serialUUIDRe.MatchString(serial) && (len(serial) < 32 || !hexRe.MatchString(serial)) {
		return fmt.Errorf("certificate: institutional serial %q is not an RFC 4122 UUID or hex serial", serial)
	}
	if strings.TrimSpace(in.IssuerDN.CN) == "" {
		return fmt.Errorf("certificate: institutional issuer DN requires CN")
	}
	u, err := url.Parse(strings.TrimSpace(in.SubjectURI))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("certificate: institutional subject_uri must be an absolute URL")
	}
	nb, err := time.Parse(time.RFC3339, strings.TrimSpace(in.NotBefore))
	if err != nil {
		return fmt.Errorf("certificate: institutional not_before: %w", err)
	}
	na, err := time.Parse(time.RFC3339, strings.TrimSpace(in.NotAfter))
	if err != nil {
		return fmt.Errorf("certificate: institutional not_after: %w", err)
	}
	if !na.After(nb) {
		return fmt.Errorf("certificate: institutional not_after must be after not_before")
	}
	switch in.Mode {
	case ModeActive, ModeReadOnly, ModeLoadPentest:
	default:
		return fmt.Errorf("certificate: institutional mode %q is not one of %s, %s, %s", in.Mode, ModeActive, ModeReadOnly, ModeLoadPentest)
	}
	switch in.AssuranceGrade {
	case "A+", "A", "B", "C", "D", "F":
	default:
		return fmt.Errorf("certificate: institutional assurance grade %q is not A+/A/B/C/D/F", in.AssuranceGrade)
	}
	for _, ctl := range in.ComplianceMatrix {
		if strings.TrimSpace(ctl.Framework) == "" || strings.TrimSpace(ctl.ID) == "" {
			return fmt.Errorf("certificate: compliance matrix row needs framework and id")
		}
		switch strings.ToUpper(strings.TrimSpace(ctl.Status)) {
		case "PASS", "FAIL", "NOT_TESTED", "NOT TESTED":
		default:
			return fmt.Errorf("certificate: compliance status %q is not PASS/FAIL/NOT_TESTED", ctl.Status)
		}
	}
	seen := map[string]bool{}
	for _, so := range in.QuorumSignoffs {
		if strings.TrimSpace(so.Officer) == "" {
			return fmt.Errorf("certificate: quorum sign-off without an officer")
		}
		if len(so.KeyID) < 16 || !hexRe.MatchString(so.KeyID) {
			return fmt.Errorf("certificate: quorum sign-off for %q has no valid key fingerprint", so.Officer)
		}
		if _, err := time.Parse(time.RFC3339, strings.TrimSpace(so.SignedAt)); err != nil {
			return fmt.Errorf("certificate: quorum sign-off for %q: %w", so.Officer, err)
		}
		if seen[so.Officer] {
			return fmt.Errorf("certificate: duplicate quorum sign-off for %q", so.Officer)
		}
		seen[so.Officer] = true
	}
	if m := strings.TrimSpace(in.MerkleRoot); m != "" && (len(m) != 64 || !hexRe.MatchString(m)) {
		return fmt.Errorf("certificate: institutional merkle_root must be 64 hex characters")
	}
	return nil
}

// verifyV6 checks the v6 signed payload, the seal template, the embedded
// certificate and the institutional block.
func verifyV6(c *Certificate, pub ed25519.PublicKey, sig []byte) error {
	if err := verifyEnvelopeSigned(c, pub, sig, canonicalV6); err != nil {
		return err
	}
	if err := ValidateInstitutional(c.Institutional); err != nil {
		return err
	}
	if strings.TrimSpace(c.HTML) == "" {
		return fmt.Errorf("certificate: a %s certificate must carry its rendered document", VersionV6)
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

// v6BaselineFrameworks are the four regulatory frameworks the institutional
// matrix always names. A control that was not assessed is recorded as
// NOT_TESTED - never as a pass.
var v6BaselineFrameworks = []struct{ framework, id, title string }{
	{"ISO/IEC 27001:2022", "A.8.25", "Secure development life cycle"},
	{"PCI-DSS v4.0", "6.2.4", "Secure coding practices"},
	{"OWASP ASVS 4.0", "V1.2.3", "Input validation"},
	{"Data Localization O'RQ-547", "3.1", "Local data storage"},
}

// V6Status folds the scanner's status vocabulary onto the institutional
// matrix's three states. Anything that is not a measured PASS or FAIL is
// NOT_TESTED: the matrix never upgrades an "ATTENTION" or an informational
// note into a pass.
func V6Status(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "PASS":
		return "PASS"
	case "FAIL":
		return "FAIL"
	default:
		return "NOT_TESTED"
	}
}

// DefaultInstitutional builds the standard v6 signed block from an
// assessment: the issuer DN from the operator, the subject and window from the
// assessment, and the compliance matrix from the measured controls plus a
// NOT_TESTED baseline. Both the CLI and the dashboard use it, so the two
// cannot emit institutionally different certificates for the same evidence.
func DefaultInstitutional(a Assessment, issuer string) Institutional {
	cn := strings.TrimSpace(issuer)
	if cn == "" {
		cn = "Sift Issuing Authority"
	}
	base, err := time.Parse(time.RFC3339, strings.TrimSpace(a.SignedAt))
	if err != nil {
		base = time.Now().UTC()
	}
	if started, serr := time.Parse(time.RFC3339, strings.TrimSpace(a.Started)); serr == nil {
		base = started
	}
	matrix := make([]ControlStatus, 0, len(a.Compliance)+len(v6BaselineFrameworks))
	seen := map[string]bool{}
	for _, c := range a.Compliance {
		matrix = append(matrix, ControlStatus{
			Framework: c.Framework, ID: c.ID, Title: c.Title, Status: V6Status(c.Status),
		})
		seen[c.Framework] = true
	}
	for _, f := range v6BaselineFrameworks {
		if seen[f.framework] {
			continue
		}
		matrix = append(matrix, ControlStatus{
			Framework: f.framework, ID: f.id, Title: f.title, Status: "NOT_TESTED",
		})
	}
	return Institutional{
		IssuerDN:         IssuerDN{CN: cn, O: "Sift Evidence Protocol", OU: "Assurance", C: "UZ"},
		SubjectURI:       a.Target,
		NotBefore:        base.UTC().Format(time.RFC3339),
		NotAfter:         base.Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339),
		Mode:             ModeActive,
		ComplianceMatrix: matrix,
	}
}
