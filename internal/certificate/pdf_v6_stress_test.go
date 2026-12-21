package certificate

// pdf_v6_stress_test.go - the v6 sheet at institutional scale: 150+ findings,
// long Unicode and URL strings, expired/future validity windows and a rotated
// signing key. The layout guards are the same geometric ones the adverse-case
// test uses: every drawn command inside the frame, no truncation marker, every
// finding printed.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// stressFindings builds n findings whose printable fields are deliberately
// hostile: long Unicode titles, very long URLs with query strings, and mixed
// scripts (Cyrillic, CJK, emoji, combining marks).
func stressFindings(n int) []Finding {
	findings := make([]Finding, 0, n)
	unicodeTitle := "Ҳисоб-китобдаги заифлик: 日本語のテスト 💳 Ünïcödé — O'zbekiston bank API"
	for i := 0; i < n; i++ {
		sev := []string{"critical", "high", "medium", "low", "info"}[i%5]
		findings = append(findings, Finding{
			ID:          fmt.Sprintf("STRESS-%03d", i),
			Severity:    sev,
			Title:       fmt.Sprintf("[%s] %s #%d", strings.ToUpper(sev), unicodeTitle, i),
			Evidence:    fmt.Sprintf("response contained %d bytes; header value %q", 1024+i, strings.Repeat("ev-", 30)),
			URL:         fmt.Sprintf("https://bank.example/api/v1/accounts/%d/statements?from=2026-01-01&to=2026-12-31&currency=UZS&trace=%s", i, strings.Repeat("ab", 40)),
			Category:    "stress",
			Impact:      "an extremely long impact statement that must wrap instead of overflowing: " + strings.Repeat("impact ", 10),
			CWE:         fmt.Sprintf("CWE-%d", 20+i%80),
			Confidence:  []string{"verified", "heuristic", "unchecked"}[i%3],
			Remediation: "apply the documented fix: " + strings.Repeat("remediate ", 8),
			References: []string{
				"https://owasp.org/www-project-top-ten/",
				"https://cwe.mitre.org/data/definitions/89.html",
			},
		})
	}
	return findings
}

// stressAssessment wraps the findings with valid counts and timestamps.
func stressAssessment(n int, started, ended string) Assessment {
	f := stressFindings(n)
	counts := Counts{}
	for _, x := range f {
		switch x.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		case "info":
			counts.Info++
		}
	}
	return Assessment{
		Target:  "https://bank.example/" + strings.Repeat("segment/", 10),
		Scope:   "all authenticated banking APIs",
		Started: started,
		Ended:   ended,
		// The duration must agree with the timestamps (validated at issue).
		Duration: func() string {
			st, err1 := time.Parse(time.RFC3339, started)
			en, err2 := time.Parse(time.RFC3339, ended)
			if err1 != nil || err2 != nil {
				return ""
			}
			return en.Sub(st).String()
		}(),
		RiskScore: 91,
		Grade:     "F",
		Verdict:   "CRITICAL RISK -- immediate remediation required",
		Counts:    counts,
		Findings:  f,
		SignedAt:  ended,
		Issuer:    "Sift Security Lab -- Asadbek Abdulboqiyev",
		Covered:   []string{"tech", "ports", "subdomains", "crawl", "headers", "tls", "waf", "load_test", "vulns", "owasp", "compliance"},
	}
}

// stressInstitutional is a rotated-key institutional block with an explicit
// validity window (which may be expired or in the future).
func stressInstitutional(notBefore, notAfter string, keyID string) Institutional {
	return Institutional{
		SerialNumber:   "22927e63-cfae-5bc5-816f-a33cb5e142cc",
		IssuerDN:       IssuerDN{CN: "Sift Security Lab", O: "Sift Evidence Protocol", OU: "Assurance", C: "UZ"},
		SubjectURI:     "https://bank.example/" + strings.Repeat("segment/", 10),
		ResolvedIP:     "203.0.113.7",
		TLSFingerprint: strings.Repeat("cd", 32),
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		Mode:           ModeLoadPentest,
		AssuranceGrade: "F",
		ComplianceMatrix: []ControlStatus{
			{Framework: "ISO/IEC 27001:2022", ID: "A.8.25", Title: "Secure development life cycle", Status: "PASS"},
			{Framework: "PCI-DSS v4.0", ID: "6.2.4", Title: "Software engineering techniques", Status: "FAIL"},
			{Framework: "OWASP ASVS 4.0", ID: "V1.2.3", Title: "Input validation", Status: "NOT_TESTED"},
			{Framework: "SOC 2 Type II", ID: "CC7.1", Title: "Detection of configuration changes", Status: "PASS"},
			{Framework: "O'RQ-547", ID: "3.4", Title: "Cardholder data protection", Status: "FAIL"},
		},
		QuorumSignoffs: []OfficerSignoff{
			{Officer: "alice", KeyID: keyID, SignedAt: notBefore},
			{Officer: "bob", KeyID: strings.Repeat("bd", 32), SignedAt: notBefore},
		},
	}
}

func TestV6Stress150FindingsLayout(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	const n = 160
	a := stressAssessment(n, "2026-12-19T15:44:01Z", "2026-12-19T16:46:04.5Z")
	c, err := IssueV6(kp, a, strings.Repeat("12", 32), "stress", stressInstitutional("2026-12-19T00:00:00Z", "2027-03-19T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	pages, all := v6DrawnLines(t, c)
	if len(pages) != v6MaxPages {
		t.Fatalf("160 findings produced %d page(s): the printed contract is one duplex sheet (%d)", len(pages), v6MaxPages)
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
				t.Errorf("page %d: baseline %.2f below the frame: %q", pi+1, y, text)
			}
			if x < 20 {
				t.Errorf("page %d: text starts at x=%.2f left of the frame: %q", pi+1, x, text)
			}
			if right := x + v6TextWidth(text, size); right > v6PageW-25 {
				t.Errorf("page %d: text reaches x=%.2f past the frame: %q", pi+1, right, text)
			}
		}
	}
	joined := strings.Join(all, "\n")
	for _, line := range all {
		if strings.Contains(line, "…") || strings.Contains(line, "...") {
			t.Errorf("a drawn line carries a truncation marker: %q", line)
		}
	}
	// Findings print in order until the back sheet is full; the rest is
	// summarized on the sheet and kept in full in the signed JSON.
	present := 0
	for i := 0; i < n; i++ {
		if strings.Contains(joined, fmt.Sprintf("STRESS-%03d", i)) {
			present++
		}
	}
	if present == 0 {
		t.Fatal("no finding was printed")
	}
	if present == n {
		t.Fatalf("all %d findings fit on two sheets: the truncation path was not exercised", n)
	}
	if want := fmt.Sprintf("%d more finding(s)", n-present); !strings.Contains(joined, want) {
		t.Fatalf("the continuation note %q is missing", want)
	}
	if !strings.Contains(joined, "FINDINGS ANNEX") {
		t.Error("no findings annex heading")
	}
}

func TestV6StressExpiredAndFutureWindows(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name                string
		notBefore, notAfter string
	}{
		{"expired", "2024-01-01T00:00:00Z", "2024-06-01T00:00:00Z"},
		{"future", "2030-01-01T00:00:00Z", "2030-06-01T00:00:00Z"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			a := stressAssessment(150, "2026-12-19T15:44:01Z", "2026-12-19T16:46:04Z")
			c, err := IssueV6(kp, a, "", "stress", stressInstitutional(tc.notBefore, tc.notAfter, strings.Repeat("ab", 32)))
			if err != nil {
				t.Fatalf("IssueV6: %v", err)
			}
			// The cryptographic seal is independent of the wall-clock window:
			// an expired or future-dated window still verifies.
			if err := Verify(c); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			pages, all := v6DrawnLines(t, c)
			if len(pages) == 0 || len(all) == 0 {
				t.Fatal("nothing drawn")
			}
			for _, draw := range pages[0] {
				x := draw[0].(float64)
				text := draw[2].([2]any)[0].(string)
				size := draw[2].([2]any)[1].(float64)
				if right := x + v6TextWidth(text, size); right > v6PageW-25 {
					t.Errorf("text past the frame: %q", text)
				}
			}
		})
	}
}

// TestV6StressInconsistentMerkleRootRejected pins the Go check the JS
// verifier already had: the institutional Merkle root must reproduce the
// attested evidence, even when the certificate is correctly signed.
func TestV6StressInconsistentMerkleRootRejected(t *testing.T) {
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := stressAssessment(150, "2026-12-19T15:00:00Z", "2026-12-19T16:00:00Z")
	inst := stressInstitutional("2026-01-01T00:00:00Z", "2026-12-31T00:00:00Z", strings.Repeat("ab", 32))
	inst.MerkleRoot = strings.Repeat("ef", 32) // does not cover the evidence
	c, err := IssueV6(kp, a, "", "stress-bad-root", inst)
	if err != nil {
		t.Fatalf("IssueV6: %v", err)
	}
	err = Verify(c)
	if err == nil || !strings.Contains(err.Error(), "Merkle root") {
		t.Fatalf("Verify = %v, want a Merkle-root rejection", err)
	}
}

func TestV6StressKeyRotationChain(t *testing.T) {
	key1, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	key2, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a1 := stressAssessment(150, "2026-12-19T15:00:00Z", "2026-12-19T16:00:00Z")
	c1, err := IssueV6(key1, a1, "", "rotation-1", stressInstitutional("2026-01-01T00:00:00Z", "2026-12-31T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	h1, err := CertificateHash(c1)
	if err != nil {
		t.Fatal(err)
	}
	a2 := stressAssessment(155, "2026-12-20T15:00:00Z", "2026-12-20T16:00:00Z")
	c2, err := IssueV6(key2, a2, h1, "rotation-2", stressInstitutional("2026-12-20T00:00:00Z", "2027-12-31T00:00:00Z", strings.Repeat("ce", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if c1.PublicKey == c2.PublicKey {
		t.Fatal("the rotated certificate reused the old key")
	}
	if err := VerifyChain([]*Certificate{c1, c2}); err != nil {
		t.Fatalf("VerifyChain after key rotation: %v", err)
	}
	// A tampered ancestor breaks the chain.
	bad := *c1
	bad.Assessment.RiskScore = 1
	if err := VerifyChain([]*Certificate{&bad, c2}); err == nil {
		t.Fatal("a tampered ancestor still chained")
	}
}

// TestV6CoSignedPDFRendersAttestations proves the dual-officer table is drawn
// inside the frame with no truncation, and that the resulting signed PDF still
// passes PKCS#7 /ByteRange verification.
func TestV6CoSignedPDFRendersAttestations(t *testing.T) {
	issuer, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	officer, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := stressAssessment(150, "2026-12-20T15:00:00Z", "2026-12-20T16:00:00Z")
	c, err := IssueV6(issuer, a, "", "cosign-pdf", stressInstitutional("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := Cosign(officer, c, "Officer Bob", "2026-12-20T17:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	pages, all := v6DrawnLines(t, c)
	for pi, page := range pages {
		for _, draw := range page {
			x := draw[0].(float64)
			y := draw[1].(float64)
			text := draw[2].([2]any)[0].(string)
			size := draw[2].([2]any)[1].(float64)
			if y < 25 {
				t.Errorf("page %d: baseline %.2f below the frame: %q", pi+1, y, text)
			}
			if right := x + v6TextWidth(text, size); right > v6PageW-25 {
				t.Errorf("page %d: text past the frame: %q", pi+1, text)
			}
		}
	}
	joined := strings.Join(all, "\n")
	for _, want := range []string{"CO-SIGNING OFFICER ATTESTATIONS", "Officer Bob", "VERIFIED"} {
		if !strings.Contains(joined, want) {
			t.Errorf("co-signed sheet is missing %q", want)
		}
	}
	for _, line := range all {
		if strings.Contains(line, "…") || strings.Contains(line, "...") {
			t.Errorf("a drawn line carries a truncation marker: %q", line)
		}
	}

	// The signed PDF must still verify its /ByteRange after the layout grew.
	raw, err := RenderPDF(c)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	res, err := VerifyPDF(raw, nil, false)
	if err != nil {
		t.Fatalf("VerifyPDF: %v", err)
	}
	if !res.RenderedMatch || !res.ObjectsMatchCertificate {
		t.Fatalf("signed PDF not bound: rendered=%v objects=%v", res.RenderedMatch, res.ObjectsMatchCertificate)
	}
	if res.Certificate == nil || len(res.Certificate.Cosignatures) != 1 {
		t.Fatal("the embedded certificate lost its co-signature")
	}
}
