package certificate

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

func v6Institutional() Institutional {
	return Institutional{
		IssuerDN:       IssuerDN{CN: "Sift QA CA", O: "TechCorp", OU: "Assurance", C: "UZ"},
		SubjectURI:     "https://bank.example",
		ResolvedIP:     "203.0.113.7",
		TLSFingerprint: "sha256:0011223344556677",
		NotBefore:      "2026-12-19T00:00:00Z",
		NotAfter:       "2027-03-19T00:00:00Z",
		Mode:           ModeLoadPentest,
		ComplianceMatrix: []ControlStatus{
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Title: "Secure coding", Status: "PASS"},
			{Framework: "ISO/IEC 27001:2022", ID: "A.8.25", Title: "Secure development", Status: "PASS"},
			{Framework: "OWASP ASVS 4.0", ID: "V1.2.3", Title: "Input validation", Status: "FAIL"},
			{Framework: "Data Localization O'RQ-547", ID: "3.1", Title: "Local storage", Status: "NOT_TESTED"},
		},
		QuorumSignoffs: []OfficerSignoff{
			{Officer: "bob", KeyID: strings.Repeat("cd", 16), SignedAt: "2026-12-19T02:00:00Z"},
			{Officer: "alice", KeyID: strings.Repeat("ab", 16), SignedAt: "2026-12-19T01:00:00Z"},
		},
	}
}

func issueValidV6(t *testing.T) *Certificate {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV6(kp, validAssessment(), "", "exp-v6", v6Institutional())
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}
	return c
}

func TestIssueV6Verifies(t *testing.T) {
	c := issueValidV6(t)
	if c.Version != VersionV6 {
		t.Fatalf("version = %q, want %q", c.Version, VersionV6)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	inst := c.Institutional
	if inst == nil {
		t.Fatal("no institutional block")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(inst.SerialNumber) {
		t.Fatalf("serial = %q, want a v5 UUID", inst.SerialNumber)
	}
	if len(inst.MerkleRoot) != 64 {
		t.Fatalf("merkle root = %q", inst.MerkleRoot)
	}
	if len(c.SealTemplateSHA) != 64 {
		t.Fatalf("seal template hash = %q", c.SealTemplateSHA)
	}
	for _, want := range []string{
		"Regulatory compliance matrix", "PCI-DSS v4.0", "ISO/IEC 27001:2022",
		"OWASP ASVS 4.0", "O&#39;RQ-547", "Cryptographic provenance &amp; verification",
		"Merkle root (evidence)", "ASSURANCE GRADE", "CRYPTOGRAPHICALLY SEALED",
		"alice", "bob",
	} {
		if !strings.Contains(c.HTML, want) {
			t.Errorf("rendered document is missing %q", want)
		}
	}
	// One authoritative provenance block: the facts that used to be printed
	// two or three times appear exactly once.
	for _, once := range []string{"Document SHA-256", "Certificate id", "Signer key id"} {
		if got := strings.Count(c.HTML, once); got != 1 {
			t.Errorf("%q appears %d times, want exactly 1", once, got)
		}
	}
}

// Any edit to the signed institutional block fails verification.
func TestV6SignsInstitutional(t *testing.T) {
	c := issueValidV6(t)
	for name, edit := range map[string]func(*Certificate){
		"serial":      func(x *Certificate) { x.Institutional.SerialNumber = "00000000-0000-5000-8000-000000000000" },
		"mode":        func(x *Certificate) { x.Institutional.Mode = ModeActive },
		"grade":       func(x *Certificate) { x.Institutional.AssuranceGrade = "F" },
		"merkle_root": func(x *Certificate) { x.Institutional.MerkleRoot = strings.Repeat("00", 32) },
		"issuer_cn":   func(x *Certificate) { x.Institutional.IssuerDN.CN = "Someone Else" },
		"not_after":   func(x *Certificate) { x.Institutional.NotAfter = "2028-01-01T00:00:00Z" },
		"control":     func(x *Certificate) { x.Institutional.ComplianceMatrix[0].Status = "FAIL" },
		"officer_key": func(x *Certificate) { x.Institutional.QuorumSignoffs[0].KeyID = strings.Repeat("ff", 16) },
	} {
		spoof := *c
		inst := *c.Institutional
		spoof.Institutional = &inst
		edit(&spoof)
		if err := Verify(&spoof); err == nil {
			t.Fatalf("an edited %s was accepted", name)
		}
	}
}

// Adding the institutional block must not change what v5 signs.
func TestV6KeepsV5PayloadUnchanged(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := validAssessment()
	v5, err := IssueV5(kp, a, "", "exp")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(v5); err != nil {
		t.Fatalf("v5 no longer verifies: %v", err)
	}
	before, err := SignedPayload(v5)
	if err != nil {
		t.Fatal(err)
	}
	// Attaching a v6 block to a v5 certificate is outside its signed payload
	// but also outside its contract: the payload itself must be unchanged.
	v5.Institutional = &Institutional{SerialNumber: "x"}
	after, err := SignedPayload(v5)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("v5 signed payload changed after adding the v6 block")
	}
}

func TestV6RejectsMalformedInstitutional(t *testing.T) {
	cases := map[string]func(*Institutional){
		"missing_cn":        func(i *Institutional) { i.IssuerDN.CN = "" },
		"bad_subject":       func(i *Institutional) { i.SubjectURI = "not a url" },
		"bad_mode":          func(i *Institutional) { i.Mode = "stealth" },
		"bad_grade":         func(i *Institutional) { i.AssuranceGrade = "Z" },
		"window_order":      func(i *Institutional) { i.NotAfter = i.NotBefore },
		"bad_status":        func(i *Institutional) { i.ComplianceMatrix[0].Status = "MAYBE" },
		"duplicate_officer": func(i *Institutional) { i.QuorumSignoffs[1].Officer = i.QuorumSignoffs[0].Officer },
		"bad_key_id":        func(i *Institutional) { i.QuorumSignoffs[0].KeyID = "zz" },
		"bad_merkle":        func(i *Institutional) { i.MerkleRoot = "abc" },
	}
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range cases {
		inst := v6Institutional()
		inst.EnsureSerial("seed")
		inst.AssuranceGrade = "A"
		inst.MerkleRoot = strings.Repeat("ab", 32)
		edit(&inst)
		if _, err := IssueV6(kp, validAssessment(), "", "exp", inst); err == nil {
			t.Fatalf("%s: malformed institutional block was accepted", name)
		}
	}
}

// The Merkle root is deterministic and covers the evidence.
func TestV6MerkleRootDeterministic(t *testing.T) {
	a := validAssessment()
	r1, err := EvidenceMerkleRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := EvidenceMerkleRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	if r1 != r2 || len(r1) != 64 {
		t.Fatalf("roots = %q, %q", r1, r2)
	}
	a.RiskScore++
	r3, err := EvidenceMerkleRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	if r3 == r1 {
		t.Fatal("the Merkle root does not depend on the assessment")
	}
}

// ── multi-standard exports ──────────────────────────────────────────────

func TestExportW3CVCProofVerifies(t *testing.T) {
	c := issueValidV6(t)
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	vc, err := ExportW3CVC(c, kp)
	if err != nil {
		t.Fatalf("ExportW3CVC: %v", err)
	}
	if vc.Proof == nil || vc.Proof.Cryptosuite != "eddsa-jcs-2022" || !strings.HasPrefix(vc.Proof.ProofValue, "z") {
		t.Fatalf("proof = %+v", vc.Proof)
	}
	if err := VerifyW3CVC(vc, kp.Public); err != nil {
		t.Fatalf("VerifyW3CVC: %v", err)
	}

	// Tampering with any signed field fails the proof.
	vc.CredentialSubject["riskScore"] = 0
	if err := VerifyW3CVC(vc, kp.Public); err == nil {
		t.Fatal("a tampered credential verified")
	}

	// A different key does not verify the original proof.
	vc2, err := ExportW3CVC(c, kp)
	if err != nil {
		t.Fatal(err)
	}
	other, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyW3CVC(vc2, other.Public); err == nil {
		t.Fatal("the proof verified under a foreign key")
	}

	// An unverifiable certificate is refused.
	bad := *c
	bad.Signature = strings.Repeat("00", 64)
	if _, err := ExportW3CVC(&bad, kp); err == nil {
		t.Fatal("an unverifiable certificate was exported")
	}
}

func TestExportX509CarriesAttestation(t *testing.T) {
	c := issueValidV6(t)
	first, err := ExportX509PEM(c)
	if err != nil {
		t.Fatalf("ExportX509PEM: %v", err)
	}
	second, err := ExportX509PEM(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("the X.509 export is not deterministic")
	}
	att, err := ReadX509Attestation(first)
	if err != nil {
		t.Fatalf("ReadX509Attestation: %v", err)
	}
	if att.CertificateID != c.CertificateID || att.Signature != c.Signature || att.IssuerKey != c.PublicKey {
		t.Fatalf("attestation = %+v", att)
	}
	payload, _ := SignedPayload(c)
	if att.PayloadSHA256 == "" || len(att.PayloadSHA256) != 64 {
		t.Fatalf("payload digest = %q (payload %d bytes)", att.PayloadSHA256, len(payload))
	}
}

// TestV6PDFCarriesPKCS7Signature: the printed copy verifies both as a Sift
// certificate and as a PKCS#7 /ByteRange signature, and any edit breaks it.
func TestV6PDFCarriesPKCS7Signature(t *testing.T) {
	c := issueValidV6(t)
	data, err := RenderPDF(c)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if err := VerifyPDFSignature(data); err != nil {
		t.Fatalf("VerifyPDFSignature: %v", err)
	}
	if _, err := VerifyPDF(data, nil, false); err != nil {
		t.Fatalf("VerifyPDF: %v", err)
	}

	// A byte flip anywhere outside the signature placeholder breaks the
	// PKCS#7 digest.
	tampered := append([]byte{}, data...)
	idx := bytes.Index(tampered, []byte("Security Assessment"))
	if idx < 0 {
		t.Fatal("marker not found in the PDF")
	}
	tampered[idx] ^= 0x01
	if err := VerifyPDFSignature(tampered); err == nil {
		t.Fatal("a tampered PDF still passed the PKCS#7 check")
	}

	// Editing the signature payload itself is caught too.
	_, contentsStart, _, err := pdfSignatureByteRange(data)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, data...)
	bad[contentsStart+10] = 'F'
	if bad[contentsStart+10] == data[contentsStart+10] {
		bad[contentsStart+10] = 'E'
	}
	if err := VerifyPDFSignature(bad); err == nil {
		t.Fatal("an edited CMS payload still passed")
	}
}

// TestLegacyPDFsStayUnsigned: v5 PDFs keep their exact bytes (no signature
// object, no AcroForm).
func TestLegacyPDFsStayUnsigned(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := IssueV5(kp, validAssessment(), "", "exp")
	if err != nil {
		t.Fatal(err)
	}
	data, err := RenderPDF(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range [][]byte{[]byte("/Type /Sig"), []byte("/AcroForm"), []byte("/ByteRange")} {
		if bytes.Contains(data, marker) {
			t.Fatalf("v5 PDF contains %q", marker)
		}
	}
}
