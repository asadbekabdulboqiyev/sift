package certificate

// pdf_certificate.go — the single definition of what a printed certificate says.
//
// # Why this is not in the CLI
//
// The text of a certificate PDF used to be assembled inside cmd/sift, and the
// verifier only compared the page against a digest the PDF carried in its own
// seal. That is circular: whoever can edit the page can also rewrite the seal,
// so the check proved "the page matches the number next to it", not "the page
// is this certificate".
//
// Concretely, the hole was: take a genuinely signed certificate for grade B,
// draw a page that says grade A, compute its digest, put that digest in the
// seal, and leave the embedded certificate untouched. Every signature check
// passed, the page matched the seal, and the printed copy claimed an A that no
// issuer ever signed.
//
// The fix is to make the text a function of the certificate. The verifier
// re-renders the expected pages from the embedded certificate and requires the
// page digest, and the seal, to equal that — not merely to agree with each
// other. So the renderer has to live in this package, where the verifier can
// call it, and both sides have to be the same code.
//
// # Compatibility
//
// The lines below are byte-for-byte the ones the CLI drew before the move, so a
// PDF printed by v0.17.0 still re-renders to the same digest and still verifies.
// Change a string here and you invalidate every printed copy; the golden test in
// pdf_certificate_test.go is there to make that a deliberate act.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

// PDFLines returns the text a certificate PDF draws, in order.
//
// The result depends only on the certificate (plus the two fields the assessment
// may leave for it to fill in), which is what lets a verifier recompute the
// expected pages from the embedded JSON alone.
func PDFLines(a Assessment, cert *Certificate) []string {
	var certID, validity, signature, publicKey string
	// The printed title names the format the seal actually uses. A v1
	// certificate keeps the original wording, so every PDF already handed to a
	// reader re-renders to the same bytes.
	format := Version
	if cert != nil {
		if strings.TrimSpace(cert.Version) != "" {
			format = cert.Version
		}
		// A caller that only has the assessment can pass cert.Assessment and
		// still get the signed values printed: they are part of the signature,
		// so dropping them would make the page disagree with the seal.
		if strings.TrimSpace(a.DocumentSHA) == "" {
			a.DocumentSHA = cert.Assessment.DocumentSHA
		}
		if strings.TrimSpace(a.SignedAt) == "" {
			a.SignedAt = cert.Assessment.SignedAt
		}
		certID = cert.CertificateID
		validity = cert.ValidityPeriod
		signature = cert.Signature
		publicKey = cert.PublicKey
	}
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info

	lines := []string{
		"Sift - Security Assessment Certificate (" + format + ")",
		"",
		"Target: " + pdfTextOrDash(a.Target),
		"Grade: " + pdfTextOrDash(a.Grade) + "   Verdict: " + pdfTextOrDash(a.Verdict) + "   Risk: " + fmt.Sprintf("%d", a.RiskScore) + "/100",
		fmt.Sprintf("Findings: %d (critical %d, high %d, medium %d, low %d, info %d)", total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info),
		"Scope: " + pdfTextOrDash(a.Scope),
		"Started: " + pdfTextTime(a.Started) + "   Ended: " + pdfTextTime(a.Ended),
		"Duration: " + pdfTextOrDash(a.Duration),
		"Issuer: " + pdfTextOrDash(a.Issuer) + "   Issued: " + pdfTextTime(a.SignedAt),
		"Tool: " + pdfTextOrDash(strings.TrimSpace(a.Tool+" "+a.ToolVersion)),
		"Scanner families: " + pdfTextList(a.Covered),
		"Certificate ID: " + pdfTextOrDash(certID),
		"Validity: " + pdfTextOrDash(validity),
	}
	if a.Capacity != nil {
		basis := "extrapolated"
		if a.Capacity.Measured {
			basis = "measured"
		}
		lines = append(lines, fmt.Sprintf("Capacity: safe ~%.0f req/s, crash ~%.0f req/s at %d users (%s; %s)",
			a.Capacity.MaxSafeRPS, a.Capacity.CrashRPS, a.Capacity.CrashUsers, basis, pdfTextOrDash(a.Capacity.Source)))
	}

	// Institutional (v6): identity, validity window, matrix, quorum and the
	// Merkle root are printed from the signed block, never re-derived.
	if cert != nil && cert.Version == VersionV6 && cert.Institutional != nil {
		in := cert.Institutional
		lines = append(lines,
			"Institutional serial: "+pdfTextOrDash(in.SerialNumber),
			"Issuer DN: "+pdfTextOrDash(in.IssuerDN.String()),
			"Subject URI: "+pdfTextOrDash(in.SubjectURI)+"   Resolved IP: "+pdfTextOrDash(in.ResolvedIP)+"   TLS: "+pdfTextOrDash(in.TLSFingerprint),
			"Validity: "+pdfTextOrDash(in.NotBefore)+" -> "+pdfTextOrDash(in.NotAfter)+"   Mode: "+pdfTextOrDash(in.Mode)+"   Assurance: "+pdfTextOrDash(in.AssuranceGrade),
			"Merkle root (evidence): "+pdfTextOrDash(in.MerkleRoot),
		)
		if len(in.ComplianceMatrix) > 0 {
			lines = append(lines, "", "Regulatory compliance matrix")
			for _, ctl := range sortedControls(in.ComplianceMatrix) {
				lines = append(lines, fmt.Sprintf("[%s] %s %s - %s",
					strings.ToUpper(pdfTextOrDash(ctl.Status)), pdfTextOrDash(ctl.Framework),
					pdfTextOrDash(ctl.ID), pdfTextOrDash(ctl.Title)))
			}
		}
		if len(in.QuorumSignoffs) > 0 {
			var q []string
			for _, so := range sortedSignoffs(in.QuorumSignoffs) {
				q = append(q, so.Officer+" ("+shortHex(so.KeyID, 16)+")")
			}
			lines = append(lines, "Quorum sign-offs: "+strings.Join(q, ", "))
		}
	}

	// The findings and the compliance mapping belong in the printed copy too: a
	// PDF that only carries the header is not a certificate, it is a stub.
	if len(a.Findings) > 0 {
		lines = append(lines, "", "Findings")
		for _, f := range a.Findings {
			lines = append(lines, fmt.Sprintf("[%s] %s - %s (%s)",
				strings.ToUpper(pdfTextOrDash(f.Severity)), pdfTextOrDash(f.Title),
				pdfTextOrDash(f.Evidence), pdfTextOrDash(f.ID)))
			if format == VersionV3 {
				// v3 findings carry the evidence tuple; print it under
				// the headline so the paper copy matches the signed JSON.
				if f.URL != "" {
					lines = append(lines, "    URL: "+f.URL)
				}
				var meta []string
				if f.CWE != "" {
					meta = append(meta, f.CWE)
				}
				if f.Parameter != "" {
					meta = append(meta, "param: "+f.Parameter)
				}
				if f.Confidence != "" {
					meta = append(meta, "confidence: "+f.Confidence)
				}
				if len(meta) > 0 {
					lines = append(lines, "    "+strings.Join(meta, " · "))
				}
				if f.PoC != "" {
					lines = append(lines, "    PoC: "+f.PoC)
				}
				if f.Remediation != "" {
					lines = append(lines, "    Fix: "+f.Remediation)
				}
				for _, ref := range f.References {
					lines = append(lines, "    Ref: "+ref)
				}
			}
		}
	}
	if len(a.Compliance) > 0 {
		lines = append(lines, "", "Compliance mapping")
		for _, c := range a.Compliance {
			lines = append(lines, fmt.Sprintf("[%s] %s %s - %s",
				strings.ToUpper(pdfTextOrDash(c.Status)), pdfTextOrDash(c.Framework),
				pdfTextOrDash(c.ID), pdfTextOrDash(c.Title)))
		}
	}

	lines = append(lines,
		"",
		"Signature (Ed25519, over canonical assessment JSON):",
		pdfTextOrDash(signature),
		"Signer public key:",
		pdfTextOrDash(publicKey),
		"Document SHA-256: "+pdfTextOrDash(a.DocumentSHA),
	)

	// Cryptographic provenance: the post-signing trust chain, printed so the
	// paper copy carries the same evidence as the JSON.
	if cert != nil {
		lines = append(lines, "", "Cryptographic provenance")
		if cert.IssuerStatement != nil {
			status, window := "", ""
			for _, k := range cert.IssuerStatement.Keys {
				if k.Key == cert.PublicKey {
					status = string(k.Status)
					switch {
					case k.NotBefore != "" && k.NotAfter != "":
						window = k.NotBefore + " -> " + k.NotAfter
					case k.NotAfter != "":
						window = "until " + k.NotAfter
					case k.NotBefore != "":
						window = "from " + k.NotBefore
					default:
						window = "unbounded"
					}
				}
			}
			lines = append(lines, fmt.Sprintf("Issuer statement: sequence %d, %s, %s", cert.IssuerStatement.Sequence, pdfTextOrDash(status), pdfTextOrDash(window)))
		} else {
			lines = append(lines, "Issuer statement: none attached")
		}
		if cert.Transparency != nil {
			witness := "not cosigned"
			if cert.Transparency.Witness != nil {
				witness = "witness cosignature present"
			}
			lines = append(lines,
				fmt.Sprintf("Transparency log: leaf #%d, tree size %d", cert.Transparency.LeafIndex, cert.Transparency.TreeHead.TreeSize),
				"Merkle root: "+pdfTextOrDash(cert.Transparency.TreeHead.RootHash),
				"Witness: "+witness)
		} else {
			lines = append(lines, "Attestation mode: Standalone Ed25519 Signed Artifact (Offline Verifiable)")
			lines = append(lines, "Integrity scope: Canonical JSON + Merkle Evidence Root")
		}
		if cert.Revocation != nil {
			lines = append(lines, fmt.Sprintf("Revocation: REVOKED at %s (%s)", pdfTextOrDash(cert.Revocation.Statement.RevokedAt), pdfTextOrDash(cert.Revocation.Statement.Reason)))
		} else {

		}
	}

	lines = append(lines,
		"",
		"This document is tamper-evident, not a warranty: it proves that the",
		"assessment above was sealed by the key named here, and that this page",
		"is the one that was sealed. Verify with: sift certificate cert.pdf",
	)
	return lines
}

// ExpectedPDFRenderedSHA256 is the digest a certificate PDF must carry, derived
// from the certificate alone. It tries the styled renderer first, then falls
// back to the legacy renderer for backward compatibility.
func ExpectedPDFRenderedSHA256(c *Certificate) string {
	if c == nil {
		return ""
	}
	if h := styledCertPDFRenderedSHA256(c); h != "" {
		return h
	}
	return legacyExpectedPDFRenderedSHA256(c)
}

func legacyExpectedPDFRenderedSHA256(c *Certificate) string {
	if c == nil {
		return ""
	}
	p := NewPDF()
	for _, line := range PDFLines(c.Assessment, c) {
		p.Text(line)
	}
	return pdfRenderedDigest(p.layout())
}

// The three helpers below are deliberately ASCII-only and separate from the
// HTML renderer's displayOrDash, which draws an em dash. A certificate printed
// before this package owned the text used "-", and a PDF must keep re-rendering
// to the digest it was sealed with.

func pdfTextTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "0001-01-01T00:00:00Z" {
		return "-"
	}
	return s
}

func pdfTextOrDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

func pdfTextList(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}

func legacyExpectedPDFObjects(c *Certificate) (map[int][]byte, int, error) {
	if c == nil {
		return nil, 0, fmt.Errorf("certificate: no certificate to render")
	}
	p := NewPDF()
	for _, line := range PDFLines(c.Assessment, c) {
		p.Text(line)
	}
	p.Seal([]byte("{}"))
	doc, err := p.Bytes()
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	d, err := parsePDFDoc(doc)
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	pages, err := d.pageContentObjects()
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	evObj := 3 + 3*len(pages)
	out := make(map[int][]byte, evObj-1)
	for n := 1; n < evObj; n++ {
		body, err := d.object(n)
		if err != nil {
			return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
		}
		out[n] = body
	}
	return out, evObj, nil
}

func styledExpectedPDFObjects(c *Certificate) (map[int][]byte, int, error) {
	return styledExpectedPDFObjectsWithOptions(c, true)
}

func styledExpectedPDFObjectsCompatV1(c *Certificate) (map[int][]byte, int, error) {
	return styledExpectedPDFObjectsWithOptions(c, false)
}

func styledExpectedPDFObjectsWithOptions(c *Certificate, fixSealPageBreaks bool) (map[int][]byte, int, error) {
	if c == nil {
		return nil, 0, fmt.Errorf("certificate: no certificate to render")
	}
	p, err := buildStyledCertPDFWithOptions(c, []byte("{}"), fixSealPageBreaks)
	if err != nil {
		return nil, 0, err
	}
	doc, err := p.Bytes()
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	d, err := parsePDFDoc(doc)
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	pages, err := d.pageContentObjects()
	if err != nil {
		return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
	}
	// styled: bold font object at 3+3*nPages, evidence at 3+3*nPages+1
	nPages := len(pages)
	evObj := 3 + 3*nPages + 1
	out := make(map[int][]byte, evObj-1)
	for n := 1; n < evObj; n++ {
		body, err := d.object(n)
		if err != nil {
			return nil, 0, fmt.Errorf("certificate: re-render: %w", err)
		}
		out[n] = body
	}
	return out, evObj, nil
}

func styledCertPDFRenderedSHA256(c *Certificate) string {
	return styledCertPDFRenderedSHA256WithOptions(c, true)
}
func styledCertPDFRenderedSHA256CompatV1(c *Certificate) string {
	return styledCertPDFRenderedSHA256WithOptions(c, false)
}
func styledCertPDFRenderedSHA256WithOptions(c *Certificate, fixSealPageBreaks bool) string {
	if c == nil {
		return ""
	}
	p, err := buildStyledCertPDFWithOptions(c, nil, fixSealPageBreaks)
	if err != nil {
		return ""
	}
	// build pages for digest as Bytes() does
	nPages := len(p.styledPages)
	pages := make([][]string, nPages)
	for i, cmds := range p.styledPages {
		for _, cmd := range cmds {
			if txt, ok := extractTjText(cmd); ok {
				pages[i] = append(pages[i], txt)
			}
		}
	}
	return pdfRenderedDigest(pages)
}

func renderStyledCertPDF(c *Certificate) ([]byte, error) {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("certificate: marshal for seal: %w", err)
	}
	p, err := buildStyledCertPDF(c, raw)
	if err != nil {
		return nil, err
	}
	doc, err := p.Bytes()
	if err != nil {
		return nil, fmt.Errorf("certificate: render pdf: %w", err)
	}
	return doc, nil
}

func certQRPayload(c *Certificate) string {
	if c == nil {
		return ""
	}
	// Deliberately NOT VerifyURL: it is a post-issuance decoration that the
	// certificate's MarshalJSON whitelist excludes, so a verifier rebuilding
	// the objects from the sealed JSON cannot reproduce a QR that encoded
	// it — the drawn QR (and thus the content stream) would differ from the
	// sealed render and every such PDF would fail object verification. The
	// payload below uses only signed, serialized fields.
	a := c.Assessment
	payload := map[string]any{"v": 1, "type": "sift.certificate", "id": strings.TrimSpace(c.CertificateID), "sha": strings.TrimSpace(a.DocumentSHA), "ver": strings.TrimSpace(c.Version), "target": strings.TrimSpace(a.Target)}
	b, _ := json.Marshal(payload)
	if len(b) > 280 {
		payload = map[string]any{"v": 1, "type": "sift.certificate", "id": strings.TrimSpace(c.CertificateID), "sha": strings.TrimSpace(a.DocumentSHA)}
		b, _ = json.Marshal(payload)
	}
	return string(b)
}

func certSevColor(sev string) (float64, float64, float64) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 0.60, 0.11, 0.11
	case "high":
		return 0.80, 0.20, 0.10
	case "medium":
		return 0.57, 0.25, 0.05
	case "low":
		return 0.09, 0.40, 0.20
	default:
		return 0.28, 0.33, 0.41
	}
}

func buildStyledCertPDF(c *Certificate, seal []byte) (*PDF, error) {
	return buildStyledCertPDFWithOptions(c, seal, true)
}

func buildStyledCertPDFWithOptions(c *Certificate, seal []byte, fixSealPageBreaks bool) (*PDF, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: no certificate to render")
	}
	// v6 has its own institutional sheet (pdf_v6.go). v1-v5 keep the layout
	// below byte for byte: their printed copies are sealed documents.
	if c.Version == VersionV6 {
		return buildStyledCertV6PDF(c, seal)
	}
	a := c.Assessment
	p := NewPDF().EnableStyled()
	if seal != nil {
		p.Seal(seal)
	}
	// A4
	W, H := pdfPageWidth, pdfPageHeight
	M := 40.0
	navy := [3]float64{0.043, 0.231, 0.400}
	gold := [3]float64{0.702, 0.537, 0.231}
	ink := [3]float64{0.110, 0.165, 0.200}
	muted := [3]float64{0.420, 0.467, 0.522}
	line := [3]float64{0.859, 0.890, 0.933}
	bg := [3]float64{0.992, 0.988, 0.973}

	drawPageChrome := func() {
		p.SetFillRGB(bg[0], bg[1], bg[2]).FillRect(0, 0, W, H)
		p.SetStrokeRGB(navy[0], navy[1], navy[2]).StrokeRect(20, 20, W-40, H-40, 2)
		p.SetStrokeRGB(gold[0], gold[1], gold[2]).StrokeRect(25, 25, W-50, H-50, 0.7)
	}
	drawPageChrome()

	// Masthead
	y := H - 55
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 22, M, y, "SIFT")
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 8, M, y-20, "SECURITY ASSESSMENT CERTIFICATE")
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 8, W-M-200, y, "ISSUED: "+pdfTextTime(a.SignedAt))
	p.TextAt("F1", 8, W-M-200, y-14, "FORMAT: "+strings.TrimSpace(c.Version))
	// Rule
	p.SetStrokeRGB(navy[0], navy[1], navy[2]).Line(M, y-24, W-M, y-24, 1.5)
	p.SetStrokeRGB(gold[0], gold[1], gold[2]).Line(M, y-28, W-M, y-28, 0.5)

	// Title
	y -= 62
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 20, M+60, y, "SECURITY ASSESSMENT CERTIFICATE")
	y -= 18
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 9, M+90, y, "This document records the signed result of a defined assessment.")
	y -= 20
	certID := strings.TrimSpace(c.CertificateID)
	if certID == "" {
		certID = "assigned on signing"
	}
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 9, M+130, y, "CERTIFICATE ID: "+certID)

	// Verdict + grade block
	y -= 45
	grade := strings.TrimSpace(a.Grade)
	if grade == "" {
		grade = "-"
	}
	verdict := strings.TrimSpace(a.Verdict)
	if verdict == "" {
		verdict = "-"
	}
	// Grade box
	p.SetStrokeRGB(gold[0], gold[1], gold[2]).StrokeRect(M, y-55, 70, 70, 1.5)
	p.SetFillRGB(1, 0.992, 0.965).FillRect(M+1, y-54, 68, 68)
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 30, M+22, y-24, grade)
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 7, M+20, y-60, "GRADE")

	// Verdict text (left column, constrained to avoid overlap with meta)
	leftMax := 24
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 14, M+90, y-10, truncatePDF(verdict, leftMax))
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 9, M+90, y-30, fmt.Sprintf("Risk score: %d / 100", a.RiskScore))
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	p.TextAt("F1", 9, M+90, y-44, truncatePDF(fmt.Sprintf("Findings: %d  (C%d H%d M%d L%d I%d)", total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info), 32))

	// Meta facts right side
	fx := W - M - 175
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 8, fx, y-10, "TARGET")
	p.SetFillRGB(ink[0], ink[1], ink[2])
	p.TextAt("F2", 9, fx, y-22, truncatePDF(pdfTextOrDash(a.Target), 30))
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 8, fx, y-38, "ISSUER")
	p.SetFillRGB(ink[0], ink[1], ink[2])
	p.TextAt("F2", 9, fx, y-50, truncatePDF(pdfTextOrDash(a.Issuer), 30))
	if a.Capacity != nil {
		basis := "est."
		if a.Capacity.Measured {
			basis = "measured"
		}
		p.SetFillRGB(muted[0], muted[1], muted[2])
		p.TextAt("F1", 8, fx, y-62, "CRASH POINT ("+strings.ToUpper(basis)+")")
		p.SetFillRGB(ink[0], ink[1], ink[2])
		p.TextAt("F2", 9, fx, y-74, truncatePDF(fmt.Sprintf("~%.0f req/s at %d users", a.Capacity.CrashRPS, a.Capacity.CrashUsers), 30))
	}

	// Severity boxes
	y -= 85
	boxW := (W - 2*M - 20) / 5
	sevLabels := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	sevVals := []int{a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info}
	sevCols := [][3]float64{{0.60, 0.11, 0.11}, {0.80, 0.20, 0.10}, {0.57, 0.25, 0.05}, {0.09, 0.40, 0.20}, {0.28, 0.33, 0.41}}
	for i, lab := range sevLabels {
		bx := M + float64(i)*(boxW+5)
		p.SetFillRGB(0.97, 0.97, 0.97).FillRect(bx, y-38, boxW, 38)
		p.SetStrokeRGB(line[0], line[1], line[2]).StrokeRect(bx, y-38, boxW, 38, 0.5)
		p.SetFillRGB(sevCols[i][0], sevCols[i][1], sevCols[i][2])
		p.TextAt("F2", 16, bx+boxW/2-6, y-18, fmt.Sprintf("%d", sevVals[i]))
		p.SetFillRGB(muted[0], muted[1], muted[2])
		p.TextAt("F1", 6.5, bx+6, y-32, lab)
	}

	// Details section
	y -= 60
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 10, M, y, "ASSESSMENT DETAILS")
	p.SetStrokeRGB(line[0], line[1], line[2]).Line(M, y-4, W-M, y-4, 0.5)
	y -= 20
	details := [][2]string{
		{"Scope", pdfTextOrDash(a.Scope)},
		{"Started", pdfTextTime(a.Started)},
		{"Ended", pdfTextTime(a.Ended)},
		{"Duration", pdfTextOrDash(a.Duration)},
		{"Tool", pdfTextOrDash(strings.TrimSpace(a.Tool + " " + a.ToolVersion))},
		{"Coverage", pdfTextList(a.Covered)},
		{"Validity", pdfTextOrDash(c.ValidityPeriod)},
	}
	if a.Capacity != nil {
		details = append(details,
			[2]string{"Capacity", truncatePDF(fmt.Sprintf("safe ~%.0f req/s · crash ~%.0f req/s at %d users", a.Capacity.MaxSafeRPS, a.Capacity.CrashRPS, a.Capacity.CrashUsers), 70)},
			[2]string{"Capacity source", truncatePDF(pdfTextOrDash(a.Capacity.Source), 70)},
		)
	}
	for i, d := range details {
		dy := y - float64(i)*16
		p.SetFillRGB(muted[0], muted[1], muted[2])
		p.TextAt("F1", 8, M, dy, strings.ToUpper(d[0]))
		p.SetFillRGB(ink[0], ink[1], ink[2])
		p.TextAt("F1", 9, M+120, dy, truncatePDF(d[1], 70))
	}
	y -= float64(len(details))*16 + 10

	// Findings
	if len(a.Findings) > 0 && y > 120 {
		p.SetFillRGB(navy[0], navy[1], navy[2])
		p.TextAt("F2", 10, M, y, "FINDINGS")
		p.SetStrokeRGB(line[0], line[1], line[2]).Line(M, y-4, W-M, y-4, 0.5)
		y -= 20
		for _, f := range a.Findings {
			if y < 80 {
				p.Page()
				drawPageChrome()
				y = H - 60
			}
			r, g, bcol := certSevColor(f.Severity)
			p.SetFillRGB(r, g, bcol)
			p.TextAt("F2", 8, M, y, strings.ToUpper(pdfTextOrDash(f.Severity)))
			p.SetFillRGB(ink[0], ink[1], ink[2])
			p.TextAt("F1", 9, M+55, y, truncatePDF(pdfTextOrDash(f.Title), 75))
			p.SetFillRGB(muted[0], muted[1], muted[2])
			// v6: the annex prints each finding once; an evidence line that only
			// repeats the [SEVERITY] title row is dropped (v1-v5 keep their
			// exact bytes).
			evLine := pdfTextOrDash(f.Evidence)
			if c.Version == VersionV6 && v6RedundantEvidence(f) {
				evLine = ""
			}
			if evLine != "" {
				p.TextAt("F1", 7.5, M+55, y-11, truncatePDF(evLine, 90))
			}
			rowH := 28.0
			if c.Version == VersionV3 {
				var extra []string
				if f.URL != "" {
					extra = append(extra, f.URL)
				}
				if f.CWE != "" {
					extra = append(extra, f.CWE)
				}
				if f.Confidence != "" {
					extra = append(extra, "confidence "+f.Confidence)
				}
				if f.PoC != "" {
					extra = append(extra, "poc: "+f.PoC)
				}
				if f.Remediation != "" {
					extra = append(extra, "fix: "+f.Remediation)
				}
				if len(extra) > 0 {
					p.TextAt("F1", 7, M+55, y-20, truncatePDF(strings.Join(extra, " · "), 110))
					rowH = 36
				}
			}
			y -= rowH
		}
		y -= 6
	}

	// Compliance
	if len(a.Compliance) > 0 && y > 100 {
		p.SetFillRGB(navy[0], navy[1], navy[2])
		p.TextAt("F2", 10, M, y, "COMPLIANCE MAPPING")
		p.SetStrokeRGB(line[0], line[1], line[2]).Line(M, y-4, W-M, y-4, 0.5)
		y -= 20
		complianceLine := func(status, framework, id, title string) {
			if y < 80 {
				p.Page()
				drawPageChrome()
				y = H - 60
			}
			p.SetFillRGB(ink[0], ink[1], ink[2])
			p.TextAt("F1", 8.5, M, y, truncatePDF("["+strings.ToUpper(pdfTextOrDash(status))+"] "+pdfTextOrDash(framework)+" "+pdfTextOrDash(id)+" - "+pdfTextOrDash(title), 95))
			y -= 14
		}
		if c.Version == VersionV6 {
			// Same normalization as the signed matrix: a control never prints
			// twice with conflicting verdicts.
			rows := make([]ControlStatus, len(a.Compliance))
			for i, comp := range a.Compliance {
				rows[i] = ControlStatus{Framework: comp.Framework, ID: comp.ID, Title: comp.Title, Status: comp.Status}
			}
			for _, ctl := range CanonicalControls(rows) {
				complianceLine(ctl.Status, ctl.Framework, ctl.ID, ctl.Title)
			}
		} else {
			for _, comp := range a.Compliance {
				complianceLine(comp.Status, comp.Framework, comp.ID, comp.Title)
			}
		}
		y -= 6
	}

	// Seal block
	if y < 130 {
		p.Page()
		drawPageChrome()
		y = H - 60
	}
	p.SetFillRGB(navy[0], navy[1], navy[2])
	p.TextAt("F2", 10, M, y, "CRYPTOGRAPHIC SEAL")
	p.SetStrokeRGB(line[0], line[1], line[2]).Line(M, y-4, W-M, y-4, 0.5)
	// QR reference (cert ID + document hash)
	qrPayload := certQRPayload(c)
	if qrM, err := sealqr.Encode(qrPayload, sealqr.ECM); err == nil && len(qrM) > 0 {
		qrSize := 70.0
		qrX := W - M - qrSize
		qrYTop := y - 10
		cell := qrSize / float64(len(qrM))
		p.SetFillRGB(1, 1, 1)
		p.FillRect(qrX-2, qrYTop-qrSize-2, qrSize+4, qrSize+4)
		p.SetStrokeRGB(line[0], line[1], line[2])
		p.StrokeRect(qrX-2, qrYTop-qrSize-2, qrSize+4, qrSize+4, 0.4)
		for rr, row := range qrM {
			for cc, dark := range row {
				if dark {
					px := qrX + float64(cc)*cell
					py := qrYTop - float64(rr)*cell - cell
					p.SetFillRGB(0.07, 0.09, 0.15)
					p.FillRect(px, py, cell+0.2, cell+0.2)
				}
			}
		}
		p.SetFillRGB(muted[0], muted[1], muted[2])
		p.TextAt("F1", 6.0, qrX-2, qrYTop-qrSize-12, "SCAN TO VERIFY - LIVE CRYPTOGRAPHIC CHECK")
	}
	y -= 22
	sealLines := [][2]string{
		{"Certificate ID", pdfTextOrDash(c.CertificateID)},
		{"Document SHA-256", pdfTextOrDash(a.DocumentSHA)},
		{"Signer public key", pdfTextOrDash(c.PublicKey)},
		{"Validity period", pdfTextOrDash(c.ValidityPeriod)},
		{"Previous cert hash", pdfTextOrDash(c.PreviousCertificateHash)},
	}
	for _, sl := range sealLines {
		if y < 60 {
			p.Page()
			drawPageChrome()
			y = H - 60
		}
		p.SetFillRGB(muted[0], muted[1], muted[2])
		p.TextAt("F1", 8, M, y, strings.ToUpper(sl[0]))
		p.SetFillRGB(ink[0], ink[1], ink[2])
		maxChars := 40
		if sl[0] == "Certificate ID" || sl[0] == "Validity period" {
			maxChars = 44
		}
		p.TextAt("F1", 7.5, M+130, y, truncatePDF(sl[1], maxChars))
		y -= 16
	}
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 8, M, y, "SIGNATURE (ED25519)")
	y -= 14
	sig := pdfTextOrDash(c.Signature)
	for _, chunk := range chunkString(sig, 88) {
		if y < 55 {
			p.Page()
			if fixSealPageBreaks {
				drawPageChrome()
			}
			y = H - 60
		}
		p.SetFillRGB(ink[0], ink[1], ink[2])
		p.TextAt("F1", 7, M, y, chunk)
		y -= 11
	}
	y -= 8
	if y < 50 {
		p.Page()
		if fixSealPageBreaks {
			drawPageChrome()
		}
		y = H - 60
	}
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 7.5, M, y, "This document is tamper-evident, not a warranty. Verify with: sift certificate cert.pdf")

	// Footer on last page
	p.SetStrokeRGB(line[0], line[1], line[2]).Line(M, 35, W-M, 35, 0.5)
	p.SetFillRGB(muted[0], muted[1], muted[2])
	p.TextAt("F1", 7, M, 25, "Sift Security Assessment Certificate · "+certID)

	// ss-cert/v6 PDFs carry a real PKCS#7 detached signature over /ByteRange.
	// v1-v5 keep their exact bytes.
	if c.Version == VersionV6 {
		p.EnableSignature(c)
	}

	return p, nil
}

func truncatePDF(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

func chunkString(s string, n int) []string {
	if n <= 0 || len(s) <= n {
		return []string{s}
	}
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}
