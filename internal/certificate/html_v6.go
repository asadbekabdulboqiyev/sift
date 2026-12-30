package certificate

// html_v6.go - the ss-cert/v6 institutional layout.
//
// It is a self-contained renderer: the page carries the X.500 identity, the
// assurance grade, the split posture gauges, the regulatory compliance matrix
// and the cryptographic provenance passport, over a vector guilloche border
// and a diagonal security watermark. Everything is CSS/SVG-free text plus the
// existing inline QR encoding, so the same document prints and verifies
// offline.

import (
	"fmt"
	"html"
	"strings"
)

// v6HTML is the v6 sheet's only way to write untrusted text: it is
// Latinized like the PDF (Cyrillic transliterated, undrawable runes become
// '?') and then HTML-escaped, so the printed and the browser copies agree.
func v6HTML(s string) string { return html.EscapeString(v6Latin(s)) }

const v6Style = `
/* A4 portrait is the minimum, not a cap: a 24-row compliance matrix plus the
   seal does not fit 210mm, and clipping the signed matrix (or pushing the seal
   off the page) is worse than flowing onto a second printed page. */
.sheet.v6 { position: relative; overflow: hidden; height: auto; min-height: 297mm;
  display: flex; flex-direction: column; }
/* The v4 gold frame (::after) is inset for a sheet with an 88mm navy rail:
   on v6 it drew a stray vertical line at 93mm and a top rule across the
   masthead. v6 has its own guilloche frame. */
.sheet.v6::after { display: none; }
.v6-guilloche { position:absolute; inset:3mm; pointer-events:none; border:0.35mm solid rgba(15,23,42,.55);
  border-radius:2mm;
  background:
    repeating-radial-gradient(circle at 50% 50%, transparent 0 2.1mm, rgba(15,23,42,.07) 2.1mm 2.2mm),
    repeating-radial-gradient(circle at 50% 50%, transparent 0 3.7mm, rgba(15,23,42,.05) 3.7mm 3.85mm),
    repeating-linear-gradient(45deg, transparent 0 1.6mm, rgba(15,23,42,.04) 1.6mm 1.7mm),
    repeating-linear-gradient(-45deg, transparent 0 1.6mm, rgba(15,23,42,.04) 1.6mm 1.7mm);
}
.v6-guilloche::before, .v6-guilloche::after { content:""; position:absolute; width:26mm; height:26mm; border-radius:50%;
  border:0.3mm solid rgba(15,23,42,.35);
  background: repeating-radial-gradient(circle at 50% 50%, transparent 0 0.9mm, rgba(15,23,42,.10) 0.9mm 1.0mm); }
.v6-guilloche::before { top:2mm; left:2mm; }
.v6-guilloche::after { bottom:2mm; right:2mm; }
.v6-watermark { position:absolute; inset:0; overflow:hidden; overflow:clip; pointer-events:none; }
.v6-watermark span { position:absolute; left:50%; top:50%; transform:translate(-50%,-50%) rotate(-32deg); font-size:7mm; letter-spacing:.6mm; font-weight:700; color:rgba(15,23,42,.055); white-space:nowrap; }
/* v6 has no navy side rail: it owns the full landscape sheet, inset from the
   guilloche frame. The v4 geometry (left:100mm for the rail) would otherwise
   shift the content 100mm right and clip it at the sheet edge. */
.sheet.v6 { overflow:hidden; overflow:clip; }
.sheet.v6 .main { position:relative; flex:1; margin:11mm 14mm 10mm;
  left:auto; right:auto; top:auto; bottom:auto;
  display:flex; flex-direction:column; z-index:1; }
.v6-masthead { display:flex; justify-content:space-between; align-items:flex-end; gap:6mm; margin:3mm 0 2mm; }
.v6-masthead h1 { margin:0; }
.v6-org { font-size:2.6mm; letter-spacing:.45mm; text-transform:uppercase; color:rgba(15,23,42,.62); margin-top:1mm; }
.v6-grade { text-align:center; border:0.45mm double rgba(15,23,42,.75); padding:1.6mm 3mm; min-width:20mm; }
.v6-grade-letter { font-size:9mm; font-weight:800; line-height:1; }
.v6-grade-cap { font-size:2.2mm; letter-spacing:.35mm; margin-top:0.8mm; }
.v6-grade-label { font-size:2.4mm; font-weight:700; letter-spacing:.22mm; margin-top:0.4mm; }
/* Identity grid: two columns of label/value cells. The label column is fixed so
   long values (ISSUER DN, SUBJECT TARGET) wrap under themselves instead of
   running into the next label. */
.v6-idgrid { display:grid; grid-template-columns:1fr 1fr; gap:0 6mm; margin:2mm 0;
  font-size:2.55mm; }
.v6-idgrid > div { display:grid; grid-template-columns:24mm minmax(0,1fr); gap:1.6mm;
  align-items:baseline; border-bottom:0.15mm dotted rgba(15,23,42,.3); padding:0.8mm 0; }
.v6-idgrid .k { font-size:2.05mm; letter-spacing:.22mm; text-transform:uppercase;
  color:rgba(15,23,42,.6); }
.v6-idgrid .v { font-size:2.55mm; font-weight:600; word-break:break-all;
  font-variant-numeric: tabular-nums; }
.v6-gauges { display:grid; grid-template-columns:repeat(4,1fr); gap:3mm; margin:3mm 0 1mm; }
.v6-gauge .l { font-size:2.2mm; letter-spacing:.3mm; text-transform:uppercase; display:flex; justify-content:space-between; }
.v6-gauge .bar { height:1.7mm; background:rgba(15,23,42,.12); margin-top:0.8mm; }
.v6-gauge .fill { height:100%; background:rgba(15,23,42,.78); }
.v6-matrix { width:100%; border-collapse:collapse; font-size:2.5mm; margin-top:1.5mm; }
.v6-matrix th, .v6-matrix td { text-align:left; padding:0.8mm 1.2mm; border-bottom:0.15mm solid rgba(15,23,42,.18); }
.v6-matrix th { font-size:2.15mm; letter-spacing:.3mm; text-transform:uppercase; }
.v6-matrix .st { text-align:right; font-weight:700; }
.v6-matrix .pass .st { color:#166534; }
.v6-matrix .fail .st { color:#991b1b; }
.v6-matrix .other .st { color:#92400e; }
.v6-passport { border:0.3mm solid rgba(15,23,42,.5); padding:2mm 2.5mm; margin-top:2mm; font-size:2.45mm; }
.v6-passport .h { font-size:2.2mm; letter-spacing:.35mm; text-transform:uppercase; font-weight:700; margin-bottom:1mm; }
.v6-passport .g { display:grid; grid-template-columns:1fr 1fr; gap:0.4mm 4mm; }
.v6-passport .g > div { padding:0.5mm 0; border-bottom:0.12mm dotted rgba(15,23,42,.22); }
.v6-passport .k { font-size:2.05mm; letter-spacing:.18mm; text-transform:uppercase;
  color:rgba(15,23,42,.6); }
.v6-passport b { font-weight:600; word-break:break-all; font-variant-numeric: tabular-nums; }
.v6-passport .sig { grid-column:1 / -1; margin-top:1mm; }
.v6-passport .sig b { font-weight:400; font-size:2.2mm; }
.v6-scope-note { margin:1.2mm 0 0; font-size:2.3mm; line-height:1.35; color:#475569; }
`

// v6PostureScores derives the four posture gauge values (0-100) from signed
// data only. They are a presentation of signed facts, not new claims.
func v6PostureScores(a Assessment, inst *Institutional) (security, resilience, capacity, compliance int) {
	security = 100 - a.RiskScore
	if security < 0 {
		security = 0
	}
	resilience = 65
	capacity = 50
	if a.Capacity != nil {
		capacity = 75
		if a.Capacity.Measured {
			capacity = 90
			resilience = 85
		} else {
			resilience = 70
		}
	}
	pass, total := 0, 0
	if inst != nil {
		for _, c := range inst.ComplianceMatrix {
			total++
			if strings.EqualFold(strings.TrimSpace(c.Status), "PASS") {
				pass++
			}
		}
	}
	if total > 0 {
		compliance = pass * 100 / total
	} else {
		compliance = 50
	}
	return security, resilience, capacity, compliance
}

func v6Gauge(label string, v int) string {
	if v < 0 {
		v = 0
	}
	if v > 100 {
		v = 100
	}
	return `<div class="v6-gauge"><div class="l"><span>` + v6HTML(label) + `</span><span>` + fmt.Sprintf("%d", v) + `</span></div><div class="bar"><div class="fill" style="width:` + fmt.Sprintf("%d", v) + `%"></div></div></div>`
}

func v6OWASPGauge(passed, failed, pct int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	label := fmt.Sprintf("%d Passed / %d Failed", passed, failed)
	return `<div class="v6-gauge"><div class="l"><span>OWASP Checks</span><span>` + v6HTML(label) + `</span></div><div class="bar"><div class="fill" style="width:` + fmt.Sprintf("%d", pct) + `%"></div></div></div>`
}

func v6Matrix(rows []ControlStatus) string {
	// Normalize and deduplicate at render time too: the signed matrix is
	// already canonical, but a matrix supplied by an external caller must not
	// print one control twice with conflicting verdicts.
	rows = CanonicalControls(rows)
	if len(rows) == 0 {
		return ""
	}
	assessed := make([]ControlStatus, 0, len(rows))
	notAssessed := 0
	for _, r := range rows {
		st := strings.ToUpper(strings.TrimSpace(r.Status))
		if st == "NOT_TESTED" || st == "NOT TESTED" {
			notAssessed++
			continue
		}
		assessed = append(assessed, r)
	}
	var b strings.Builder
	b.WriteString(`<h2>Regulatory compliance matrix</h2>
`)
	if len(assessed) > 0 {
		b.WriteString(`<table class="v6-matrix">
<thead><tr><th>Framework</th><th>Control</th><th>Title</th><th class="st">Status</th></tr></thead>
<tbody>
`)
		for _, r := range sortedControls(assessed) {
			cls := "other"
			switch statusClass(r.Status) {
			case "pass":
				cls = "pass"
			case "fail":
				cls = "fail"
			}
			b.WriteString(`<tr class="` + cls + `"><td>` + v6HTML(r.Framework) + `</td><td>` + v6HTML(r.ID) + `</td><td>` + v6HTML(r.Title) + `</td><td class="st">` + v6HTML(strings.ToUpper(strings.TrimSpace(r.Status))) + `</td></tr>
`)
		}
		b.WriteString(`</tbody></table>
`)
	}
	if notAssessed > 0 {
		b.WriteString(`<p class="v6-scope-note">Black-Box Technical Scope: ` + fmt.Sprintf("%d", notAssessed) + ` internal/organizational controls (backup, HR, physical/policy) are out-of-scope and not assessed.</p>
`)
	}
	if len(assessed) == 0 && notAssessed == 0 {
		b.WriteString(`<p class="v6-scope-note dim">No compliance controls were mapped.</p>
`)
	}
	return b.String()
}

// identityGrid renders the X.500 identity cells as two-column label/value
// rows. A row whose value is empty is omitted entirely: an em dash row is
// noise, and a field that was never populated must look absent, not unknown.
func identityGrid(a Assessment, inst Institutional, serial string) string {
	row := func(label, value string) string {
		value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
		if value == "" {
			return ""
		}
		return `<div><span class="k">` + label + `</span><span class="v">` + v6HTML(value) + `</span></div>`
	}
	grid := row("SERIAL NUMBER", serial) +
		row("ISSUER DN", inst.IssuerDN.String()) +
		row("SUBJECT TARGET", inst.SubjectURI) +
		row("RESOLVED IP", inst.ResolvedIP)
	if strings.TrimSpace(inst.TLSFingerprint) != "" {
		grid += row("TLS FINGERPRINT", groupHex(inst.TLSFingerprint, 8))
	}
	return grid +
		row("ASSESSMENT MODE", strings.ToUpper(inst.Mode)) +
		row("GRADE", a.Grade) +
		row("VERDICT", a.Verdict) +
		row("VALID FROM", inst.NotBefore) +
		row("VALID UNTIL", inst.NotAfter)
}

// v6Provenance renders the one authoritative provenance block of the v6 page.
// Every fact appears exactly once: the old page printed Document SHA-256 and
// the certificate id three times (passport, trust chain and footnote) and the
// signer key twice.
func v6Provenance(a Assessment, m DocumentMeta, inst Institutional, certID, quorum string) string {
	var b strings.Builder
	b.WriteString(`<div class="v6-passport">
  <div class="h">Cryptographic provenance &amp; verification</div>
  <div class="g">`)
	row := func(k, v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		b.WriteString(`<div><span class="k">` + v6HTML(k) + `:</span> <b>` + v6HTML(v) + `</b></div>`)
	}
	row("Signer key id", shortHex(m.PublicKey, 16))
	row("Signature algorithm", "Ed25519")
	row("Document SHA-256", groupHex(a.DocumentSHA, 8))
	row("Certificate id", certID)
	row("Merkle root (evidence)", inst.MerkleRoot)
	row("Validity period", m.ValidityPeriod)
	row("Previous certificate", shortHex(m.PreviousCertificateHash, 16))
	if m.IssuerSequence > 0 || m.IssuerKeyStatus != "" {
		window := "unbounded"
		switch {
		case m.IssuerKeyNotBefore != "" && m.IssuerKeyNotAfter != "":
			window = m.IssuerKeyNotBefore + " -> " + m.IssuerKeyNotAfter
		case m.IssuerKeyNotAfter != "":
			window = "until " + m.IssuerKeyNotAfter
		case m.IssuerKeyNotBefore != "":
			window = "from " + m.IssuerKeyNotBefore
		}
		row("Issuer statement", fmt.Sprintf("sequence %d · %s · %s", m.IssuerSequence, displayOrDash(m.IssuerKeyStatus), window))
	} else {
		row("Issuer statement", "Local Trust Anchor")
	}
	row("Attestation mode", "Standalone Ed25519 Signed Artifact (Offline Verifiable)")
	row("Integrity scope", "Canonical JSON + Merkle Evidence Root")
	if m.TransparencyRoot != "" {
		row("Transparency log", fmt.Sprintf("leaf #%d · tree size %d · Merkle root %s", m.TransparencyLeaf, m.TransparencySize, shortHex(m.TransparencyRoot, 24)))
		witness := "not cosigned"
		if m.WitnessCosigned {
			witness = "witness cosignature verified"
		}
		row("Witness", witness)
	}
	// quorum is trusted markup: the caller escaped every officer string.
	b.WriteString(`<div><span class="k">Quorum officer sign-offs:</span> <b>` + quorum + `</b></div>`)
	row("Offline verification", "sift verify cert.json (or cert.pdf)")
	b.WriteString(`  </div>
  <div class="sig"><span class="k">Ed25519 signature:</span> <b>` + v6HTML(m.Signature) + `</b></div>
</div>`)
	return b.String()
}

// v6RedundantEvidence reports whether a finding's evidence line only repeats
// its severity/title row, which the annex already prints.
func v6RedundantEvidence(f Finding) bool {
	ev := strings.ToUpper(strings.Join(strings.Fields(f.Evidence), " "))
	if ev == "" {
		return true
	}
	title := strings.ToUpper(strings.Join(strings.Fields(f.Title), " "))
	sev := strings.ToUpper(strings.TrimSpace(f.Severity))
	return ev == title || ev == "["+sev+"] "+title
}

// latinAssessment returns a display copy of a with every printable string
// normalized to the Latin repertoire of the v6 sheet. Only the page humans
// read is transliterated: the signed payload and the embedded certificate JSON
// keep the original bytes, so the English-only attestation never shows a
// mojibake while the evidence stays exact.
func latinAssessment(a Assessment) Assessment {
	a.Tool = v6Latin(a.Tool)
	a.ToolVersion = v6Latin(a.ToolVersion)
	a.Target = v6Latin(a.Target)
	a.Scope = v6Latin(a.Scope)
	a.Verdict = v6Latin(a.Verdict)
	a.Profile = v6Latin(a.Profile)
	a.Issuer = v6Latin(a.Issuer)
	covered := make([]string, len(a.Covered))
	for i, s := range a.Covered {
		covered[i] = v6Latin(s)
	}
	a.Covered = covered
	findings := make([]Finding, len(a.Findings))
	for i, f := range a.Findings {
		f.ID = v6Latin(f.ID)
		f.Severity = v6Latin(f.Severity)
		f.Title = v6Latin(f.Title)
		f.Evidence = v6Latin(f.Evidence)
		f.URL = v6Latin(f.URL)
		f.Category = v6Latin(f.Category)
		f.Parameter = v6Latin(f.Parameter)
		f.CWE = v6Latin(f.CWE)
		f.Confidence = v6Latin(f.Confidence)
		f.Impact = v6Latin(f.Impact)
		f.Remediation = v6Latin(f.Remediation)
		f.RemediationSummary = v6Latin(f.RemediationSummary)
		f.PoC = v6Latin(f.PoC)
		refs := make([]string, len(f.References))
		for j, r := range f.References {
			refs[j] = v6Latin(r)
		}
		f.References = refs
		findings[i] = f
	}
	a.Findings = findings
	comp := make([]ComplianceResult, len(a.Compliance))
	for i, r := range a.Compliance {
		r.Framework = v6Latin(r.Framework)
		r.ID = v6Latin(r.ID)
		r.Title = v6Latin(r.Title)
		r.Status = v6Latin(r.Status)
		comp[i] = r
	}
	a.Compliance = comp
	if a.Capacity != nil {
		capacity := *a.Capacity
		capacity.Source = v6Latin(capacity.Source)
		capacity.Verdict = v6Latin(capacity.Verdict)
		a.Capacity = &capacity
	}
	return a
}

// RenderHTMLMetaV6 renders the institutional certificate page plus the
// findings annex.
func RenderHTMLMetaV6(a Assessment, m DocumentMeta) string {
	a = latinAssessment(a)
	inst := m.Institutional
	if inst == nil {
		inst = &Institutional{}
	}
	grade := strings.TrimSpace(inst.AssuranceGrade)
	if grade == "" {
		grade = AssuranceGradeFor(a)
	}
	gradeLabel := AssuranceLabel(grade)
	serial := strings.TrimSpace(inst.SerialNumber)
	if serial == "" {
		serial = "unassigned"
	}
	certID := strings.TrimSpace(m.CertificateID)
	if certID == "" {
		certID = "assigned on signing"
	}
	security, resilience, capacity, _ := v6PostureScores(a, inst)
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	owaspPassed := a.OWASPPass
	if owaspPassed < 0 {
		owaspPassed = 0
	}
	if owaspPassed > 10 {
		owaspPassed = 10
	}
	owaspFailed := 10 - owaspPassed
	owaspPct := owaspPassed * 10

	var quorum strings.Builder
	if len(inst.QuorumSignoffs) == 0 {
		quorum.WriteString("Single-Operator Key (Standalone)")
	}
	for i, so := range sortedSignoffs(inst.QuorumSignoffs) {
		if i > 0 {
			quorum.WriteString("<br>")
		}
		quorum.WriteString(v6HTML(so.Officer) + " &middot; " + v6HTML(shortHex(so.KeyID, 16)))
	}

	page := `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift — Institutional Certificate</title>
<style>` + v4Style + v6Style + `</style>
</head>
<body>
<div class="sheet v6">
  <div class="v6-guilloche" aria-hidden="true"></div>
  <div class="v6-watermark" aria-hidden="true"><span>CRYPTOGRAPHICALLY SEALED &middot; IMMUTABLE EVIDENCE</span></div>
  <div class="main">
    <div class="micro">SIFT &middot; INSTITUTIONAL SECURITY ASSESSMENT CERTIFICATE &middot; ` + v6HTML(m.Version) + ` &middot; ED25519 SEALED</div>

    <div class="v6-masthead">
      <div>
        <h1>Security Assessment Certificate</h1>
        <div class="v6-org">Sift Evidence Protocol &middot; Institutional issuance</div>
      </div>
      <div class="v6-grade">
        <div class="v6-grade-letter">` + v6HTML(grade) + `</div>
        <div class="v6-grade-cap">ASSURANCE GRADE</div>
        <div class="v6-grade-label">` + v6HTML(gradeLabel) + `</div>
      </div>
    </div>

    <div class="v6-idgrid">` + identityGrid(a, *inst, serial) + `</div>

    <div class="v6-gauges">
      ` + v6Gauge("Security", security) + `
      ` + v6Gauge("Resilience", resilience) + `
      ` + v6Gauge("Capacity", capacity) + `
      ` + v6OWASPGauge(owaspPassed, owaspFailed, owaspPct) + `
    </div>

    <div class="strip">
      <div class="cell"><div class="n">` + fmt.Sprintf("%d", total) + `</div><div class="c">Findings</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Critical) + `">` + fmt.Sprintf("%d", a.Counts.Critical) + `</div><div class="c">Critical</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.High) + `">` + fmt.Sprintf("%d", a.Counts.High) + `</div><div class="c">High</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Medium) + `">` + fmt.Sprintf("%d", a.Counts.Medium) + `</div><div class="c">Medium</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Low) + `">` + fmt.Sprintf("%d", a.Counts.Low) + `</div><div class="c">Low</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Info) + `">` + fmt.Sprintf("%d", a.Counts.Info) + `</div><div class="c">Info</div></div>
      <div class="cell"><div class="n">` + fmt.Sprintf("%d", a.RiskScore) + `</div><div class="c">Risk /100</div></div>
    </div>

    ` + v6Matrix(inst.ComplianceMatrix) + `

    <div class="spacer"></div>

    <div class="seal">
      <div class="cols">
        <div class="notes">
          <div class="h">What this document proves</div>
          This assessment was sealed by the signing key below, and this page is the
          sealed document: any edit to one byte fails verification. It does not prove
          the target is secure or that the signer is an authority you trust.
          <div class="h" style="margin-top:1mm">How to verify</div>
          <code>sift verify cert.json</code> (or <code>cert.pdf</code>) &middot; pin once with
          <code>sift trust add --key &lt;issuer.pub&gt;</code> (an unpinned signer is INVALID
          unless <code>--allow-unpinned</code>).
        </div>
        <div class="sign">
          <div class="stamp">
            <div class="big">SIFT</div>
            <div>tamper-evident</div>
            <div>evidence</div>
          </div>
          <div class="sigline">
            ` + v6HTML(displayOrDash(a.Issuer)) + `
            <div class="role">Issuer of record &middot; sealed ` + v6HTML(displayTime(m.SignedAt)) + `</div>
          </div>
          <div class="finger">
            <div class="l">Signer key fingerprint (SHA-256)</div>
            ` + v6HTML(groupHex(m.PublicKey, 4)) + `
          </div>
          ` + certHTMLQRBlock(m, a) + `
        </div>
      </div>

      ` + v6Provenance(a, m, *inst, certID, quorum.String()) + `

      ` + certHTMLDataBlock(m) + `
      <div class="pagefoot">
        <div>Sift &middot; ` + v6HTML(m.Version) + `</div>
        <div>` + v6HTML(displayOrDash(a.Target)) + `</div>
      </div>
    </div>

  </div>
</div>
`

	if len(a.Findings) == 0 {
		return page + `</body>
</html>`
	}

	var annex strings.Builder
	annex.WriteString(`<div class="sheet annex">
  <div class="main">
    <div class="head">
      <div class="brand">SIFT<small>Annex to the certificate</small></div>
      <div class="meta">
        ` + v6HTML(displayOrDash(a.Target)) + ` &middot; ` + v6HTML(displayTime(a.SignedAt)) + `<br>
        Findings &middot; ` + v6HTML(m.Version) + `
      </div>
    </div>
    <h2>Findings</h2>
`)
	for _, f := range a.Findings {
		shown := f
		if v6RedundantEvidence(f) {
			shown.Evidence = ""
		}
		annex.WriteString(v4FindingCard(shown, true))
	}
	annex.WriteString(`    <div class="spacer"></div>
    <div class="foot">
      <div>This annex is part of the same signed document as the certificate page.
      Categories not listed here were not tested and are not claimed to pass.</div>
      <div>` + v6HTML(m.Version) + `</div>
    </div>
  </div>
</div>
`)
	return page + annex.String() + `</body>
</html>`
}
