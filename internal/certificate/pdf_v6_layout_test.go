package certificate

// pdf_v6_layout_test.go - geometric guards for the v6 printed sheet.
//
// The defects this layout replaced were all measurable: a string cut with an
// ellipsis, a caption past the frame, a page that carried nothing. These tests
// rebuild the sheet from a deliberately hostile certificate and read every
// drawn text command back: each must fit inside the page frame, each baseline
// must stay above it, no string may carry a truncation marker, and no page may
// be empty.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// v6LayoutCommand matches one styled text command written by TextAt.
var v6LayoutCommand = regexp.MustCompile(`^BT /(F[12]) ([0-9.]+) Tf ([0-9.]+) ([0-9.]+) Td \((.*)\) Tj ET$`)

// hostileV6Cert is a v6 certificate whose every printable field is longer than
// its cell, so the layout is exercised at its worst.
func hostileV6Cert() *Certificate {
	long := strings.Repeat("A very long institutional value that must wrap instead of being cut ", 3)
	a := Assessment{
		Target:    "https://target.example/" + strings.Repeat("segment/", 10),
		Scope:     long,
		Started:   "2026-12-19T15:44:01.123456789Z",
		Ended:     "2026-12-19T15:44:27.987654321Z",
		Duration:  "26.864197532s",
		RiskScore: 82,
		Grade:     "F",
		Verdict:   "CRITICAL RISK -- Immediate Remediation Required; Finding confidence: verified=0 heuristic=4 unchecked=2 risk=82",
		Counts:    Counts{Critical: 2, High: 1, Medium: 3, Low: 1, Info: 2},
		Issuer:    "Sift Security Lab -- Asadbek Abdulboqiyev",
		SignedAt:  "2026-12-19T15:44:27.987654321Z",
		Covered:   []string{"tech", "ports", "subdomains", "crawl", "headers", "tls", "waf", "load_test", "vulns", "owasp", "compliance"},
		Findings: []Finding{
			{
				ID:       "HDR-001",
				Severity: "critical",
				Title:    "[VERIFIED] Missing/Weak Security Header: " + long,
				Evidence: long,
			},
		},
		DocumentSHA: strings.Repeat("ab", 32),
	}
	inst := Institutional{
		SerialNumber:   "22927e63-cfae-5bc5-816f-a33cb5e142cc",
		IssuerDN:       IssuerDN{CN: "Sift Security Lab", O: "Sift Evidence Protocol", OU: "Assurance", C: "UZ"},
		SubjectURI:     a.Target,
		ResolvedIP:     "203.0.113.7",
		TLSFingerprint: strings.Repeat("cd", 32),
		NotBefore:      "2026-12-19T15:44:01Z",
		NotAfter:       "2027-03-19T15:44:01Z",
		Mode:           ModeLoadPentest,
		AssuranceGrade: "F",
		MerkleRoot:     strings.Repeat("ef", 32),
		ComplianceMatrix: []ControlStatus{
			{Framework: "ISO/IEC 27001:2022", ID: "A.8.25", Title: long, Status: "PASS"},
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Title: long, Status: "FAIL"},
			{Framework: "OWASP ASVS 4.0", ID: "V1.2.3", Title: long, Status: "NOT_TESTED"},
		},
		QuorumSignoffs: []OfficerSignoff{
			{Officer: "alice", KeyID: strings.Repeat("ab", 32), SignedAt: "2026-12-19T15:44:02Z"},
		},
	}
	return &Certificate{
		Version:                 VersionV6,
		Assessment:              a,
		Institutional:           &inst,
		CertificateID:           "ss-cert-0123456789abcdef",
		ValidityPeriod:          "90 days",
		PreviousCertificateHash: strings.Repeat("12", 32),
		PublicKey:               strings.Repeat("34", 32),
		Signature:               strings.Repeat("56", 64),
		SignedAt:                a.SignedAt,
	}
}

// v6DrawnLines reads every text command back from the styled pages.
func v6DrawnLines(t *testing.T, c *Certificate) (pages [][][3]any, all []string) {
	t.Helper()
	p, err := buildStyledCertV6PDF(c, nil)
	if err != nil {
		t.Fatalf("buildStyledCertV6PDF: %v", err)
	}
	if len(p.styledPages) == 0 {
		t.Fatal("no pages were produced")
	}
	for pi, cmds := range p.styledPages {
		var boxed [][3]any
		for _, cmd := range cmds {
			m := v6LayoutCommand.FindStringSubmatch(cmd)
			if m == nil {
				continue
			}
			size, _ := strconv.ParseFloat(m[2], 64)
			x, _ := strconv.ParseFloat(m[3], 64)
			y, _ := strconv.ParseFloat(m[4], 64)
			txt, ok := extractTjText(cmd)
			if !ok {
				t.Fatalf("page %d: text command carries no extractable string: %q", pi+1, cmd)
			}
			boxed = append(boxed, [3]any{x, y, [2]any{txt, size}})
			all = append(all, txt)
		}
		pages = append(pages, boxed)
	}
	return pages, all
}

func TestV6PDFLayoutStaysInsideTheFrame(t *testing.T) {
	c := hostileV6Cert()
	pages, all := v6DrawnLines(t, c)
	if len(all) == 0 {
		t.Fatal("the sheet draws no text")
	}
	for pi, page := range pages {
		if len(page) == 0 {
			t.Fatalf("page %d is empty", pi+1)
		}
		for _, draw := range page {
			x := draw[0].(float64)
			y := draw[1].(float64)
			text := draw[2].([2]any)[0].(string)
			size := draw[2].([2]any)[1].(float64)
			if y < 25 {
				t.Errorf("page %d: baseline %.2f is below the frame: %q", pi+1, y, text)
			}
			if right := x + v6TextWidth(text, size); right > pdfPageWidth-25 {
				t.Errorf("page %d: text reaches x=%.2f, past the frame (%.2f): %q", pi+1, right, pdfPageWidth-25, text)
			}
			if x < 20 {
				t.Errorf("page %d: text starts at x=%.2f, left of the frame: %q", pi+1, x, text)
			}
		}
	}
}

func TestV6PDFNeverTruncates(t *testing.T) {
	_, all := v6DrawnLines(t, hostileV6Cert())
	for _, line := range all {
		if strings.Contains(line, "…") || strings.Contains(line, "...") {
			t.Errorf("a drawn line carries a truncation marker: %q", line)
		}
	}
}

func TestV6PDFPrintsTheInstitutionalSections(t *testing.T) {
	c := hostileV6Cert()
	_, all := v6DrawnLines(t, c)
	joined := strings.Join(all, "\n")
	for _, want := range []string{
		"SIFT // INSTITUTIONAL SECURITY & RESILIENCE ATTESTATION",
		"22927e63-cfae-5bc5-816f-a33cb5e142cc",
		"REGULATORY COMPLIANCE MATRIX",
		"ISO/IEC 27001:2022",
		"PCI-DSS v4.0",
		"OWASP ASVS 4.0",
		"PASS", "FAIL", "NOT_TESTED",
		"CRYPTOGRAPHIC PROVENANCE & PKCS#7 SEAL",
		"DOCUMENT SHA-256",
		"SIGNER PUBLIC KEY ID",
		"MERKLE ROOT (RFC 6962)",
		"PKCS#7 /BYTERANGE",
		"EMBEDDED & VERIFIABLE",
		"ED25519 SIGNATURE (FULL)",
		c.Signature,
		"FINDINGS ANNEX",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the printed sheet is missing %q", want)
		}
	}
	// Human timestamps only: the raw RFC 3339 with sub-second precision must not
	// appear on the page.
	for _, raw := range []string{c.Assessment.Started, c.Assessment.Ended, c.Assessment.SignedAt} {
		if strings.Contains(joined, raw) {
			t.Errorf("the sheet printed the raw timestamp %q", raw)
		}
	}
	if !strings.Contains(joined, "2026-12-19 15:44 UTC") {
		t.Error("the sheet does not print the human-readable timestamp")
	}
}
