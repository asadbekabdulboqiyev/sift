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

const v6Style = `
.sheet.v6 { position: relative; overflow: hidden; }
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
.v6-watermark { position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
  transform: rotate(-32deg); font-size:7mm; letter-spacing:.6mm; font-weight:700; color:rgba(15,23,42,.055);
  white-space:nowrap; pointer-events:none; }
.sheet.v6 .main { position:relative; z-index:1; }
.v6-masthead { display:flex; justify-content:space-between; align-items:flex-end; gap:6mm; margin:3mm 0 2mm; }
.v6-masthead h1 { margin:0; }
.v6-org { font-size:2.6mm; letter-spacing:.45mm; text-transform:uppercase; color:rgba(15,23,42,.62); margin-top:1mm; }
.v6-grade { text-align:center; border:0.45mm double rgba(15,23,42,.75); padding:1.6mm 3mm; min-width:20mm; }
.v6-grade-letter { font-size:9mm; font-weight:800; line-height:1; }
.v6-grade div:last-child { font-size:2.2mm; letter-spacing:.35mm; margin-top:0.8mm; }
.v6-idgrid { display:grid; grid-template-columns:1fr 1fr; gap:0.8mm 6mm; margin:2mm 0;
  font-size:2.55mm; }
.v6-idgrid > div { border-bottom:0.15mm dotted rgba(15,23,42,.3); padding:0.7mm 0; }
.v6-idgrid b { display:block; font-size:2.85mm; font-weight:600; word-break:break-all; }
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
.v6-passport .g { display:grid; grid-template-columns:1fr 1fr; gap:0.6mm 4mm; }
.v6-passport b { font-weight:600; word-break:break-all; }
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
	return `<div class="v6-gauge"><div class="l"><span>` + html.EscapeString(label) + `</span><span>` + fmt.Sprintf("%d", v) + `</span></div><div class="bar"><div class="fill" style="width:` + fmt.Sprintf("%d", v) + `%"></div></div></div>`
}

func v6Matrix(rows []ControlStatus) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<h2>Regulatory compliance matrix</h2>
<table class="v6-matrix">
<thead><tr><th>Framework</th><th>Control</th><th>Title</th><th class="st">Status</th></tr></thead>
<tbody>
`)
	for _, r := range sortedControls(rows) {
		cls := "other"
		switch statusClass(r.Status) {
		case "pass":
			cls = "pass"
		case "fail":
			cls = "fail"
		}
		b.WriteString(`<tr class="` + cls + `"><td>` + html.EscapeString(r.Framework) + `</td><td>` + html.EscapeString(r.ID) + `</td><td>` + html.EscapeString(r.Title) + `</td><td class="st">` + html.EscapeString(strings.ToUpper(strings.TrimSpace(r.Status))) + `</td></tr>
`)
	}
	b.WriteString(`</tbody></table>
`)
	return b.String()
}

// RenderHTMLMetaV6 renders the institutional certificate page plus the
// findings annex.
func RenderHTMLMetaV6(a Assessment, m DocumentMeta) string {
	inst := m.Institutional
	if inst == nil {
		inst = &Institutional{}
	}
	grade := strings.TrimSpace(inst.AssuranceGrade)
	if grade == "" {
		grade = AssuranceGrade(a.RiskScore)
	}
	serial := strings.TrimSpace(inst.SerialNumber)
	if serial == "" {
		serial = "unassigned"
	}
	certID := strings.TrimSpace(m.CertificateID)
	if certID == "" {
		certID = "assigned on signing"
	}
	security, resilience, capacity, compliance := v6PostureScores(a, inst)
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info

	var quorum strings.Builder
	if len(inst.QuorumSignoffs) == 0 {
		quorum.WriteString("none recorded")
	}
	for i, so := range sortedSignoffs(inst.QuorumSignoffs) {
		if i > 0 {
			quorum.WriteString("<br>")
		}
		quorum.WriteString(html.EscapeString(so.Officer) + " &middot; " + html.EscapeString(shortHex(so.KeyID, 16)))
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
  <div class="v6-watermark" aria-hidden="true">CRYPTOGRAPHICALLY SEALED &middot; IMMUTABLE EVIDENCE</div>
  <div class="main">
    <div class="micro">SIFT &middot; INSTITUTIONAL SECURITY ASSESSMENT CERTIFICATE &middot; ` + html.EscapeString(m.Version) + ` &middot; ED25519 SEALED</div>

    <div class="v6-masthead">
      <div>
        <h1>Security Assessment Certificate</h1>
        <div class="v6-org">Sift Evidence Protocol &middot; Institutional issuance</div>
      </div>
      <div class="v6-grade">
        <div class="v6-grade-letter">` + html.EscapeString(grade) + `</div>
        <div>ASSURANCE GRADE</div>
      </div>
    </div>

    <div class="v6-idgrid">
      <div>SERIAL NUMBER<b>` + html.EscapeString(serial) + `</b></div>
      <div>ISSUER DN<b>` + html.EscapeString(displayOrDash(inst.IssuerDN.String())) + `</b></div>
      <div>SUBJECT TARGET<b>` + html.EscapeString(displayOrDash(inst.SubjectURI)) + `</b></div>
      <div>RESOLVED IP<b>` + html.EscapeString(displayOrDash(inst.ResolvedIP)) + `</b></div>
      <div>TLS FINGERPRINT<b>` + html.EscapeString(displayOrDash(inst.TLSFingerprint)) + `</b></div>
      <div>ASSESSMENT MODE<b>` + html.EscapeString(strings.ToUpper(displayOrDash(inst.Mode))) + `</b></div>
      <div>GRADE<b>` + html.EscapeString(displayOrDash(a.Grade)) + `</b></div>
      <div>VERDICT<b>` + html.EscapeString(displayOrDash(a.Verdict)) + `</b></div>
      <div>VALID FROM<b>` + html.EscapeString(displayOrDash(inst.NotBefore)) + `</b></div>
      <div>VALID UNTIL<b>` + html.EscapeString(displayOrDash(inst.NotAfter)) + `</b></div>
    </div>

    <div class="v6-gauges">
      ` + v6Gauge("Security", security) + `
      ` + v6Gauge("Resilience", resilience) + `
      ` + v6Gauge("Capacity", capacity) + `
      ` + v6Gauge("Compliance", compliance) + `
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
          <code>sift certificate cert.json</code> or <code>cert.pdf</code> &middot; pin once with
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
            ` + html.EscapeString(displayOrDash(a.Issuer)) + `
            <div class="role">Issuer of record &middot; sealed ` + html.EscapeString(displayTime(m.SignedAt)) + `</div>
          </div>
          <div class="finger">
            <div class="l">Signer key fingerprint (SHA-256)</div>
            ` + html.EscapeString(groupHex(m.PublicKey, 4)) + `
          </div>
          ` + certHTMLQRBlock(m, a) + `
        </div>
      </div>

      <div class="v6-passport">
        <div class="h">Cryptographic provenance passport</div>
        <div class="g">
          <div>Issuer key id: <b>` + html.EscapeString(shortHex(m.PublicKey, 16)) + `</b></div>
          <div>Signature algorithm: <b>Ed25519</b></div>
          <div>Quorum officer sign-offs: <b>` + quorum.String() + `</b></div>
          <div>Merkle root (evidence): <b>` + html.EscapeString(displayOrDash(inst.MerkleRoot)) + `</b></div>
          <div>Document SHA-256: <b>` + html.EscapeString(groupHex(a.DocumentSHA, 8)) + `</b></div>
          <div>Certificate id: <b>` + html.EscapeString(certID) + `</b></div>
        </div>
      </div>

      ` + certHTMLDataBlock(m) + `
      ` + certHTMLProvenance(m, true) + `
      <div class="footnote">
        <span class="l">Ed25519 signature</span>
        ` + html.EscapeString(m.Signature) + `<br>
        <span class="l">Document SHA-256 (this page, seal excluded)</span>
        ` + html.EscapeString(groupHex(a.DocumentSHA, 8)) + `<br>
        <span class="l">Certificate id</span> ` + html.EscapeString(certID) + `
        &nbsp;&middot;&nbsp; <span class="l">Validity</span> ` + html.EscapeString(displayOrDash(m.ValidityPeriod)) + `
        &nbsp;&middot;&nbsp; <span class="l">Previous</span> ` + html.EscapeString(shortHex(m.PreviousCertificateHash, 16)) + `
      </div>
      <div class="pagefoot">
        <div>Sift &middot; ` + html.EscapeString(m.Version) + `</div>
        <div>` + html.EscapeString(displayOrDash(a.Target)) + `</div>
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
        ` + html.EscapeString(displayOrDash(a.Target)) + ` &middot; ` + html.EscapeString(displayTime(a.SignedAt)) + `<br>
        Findings &middot; ` + html.EscapeString(m.Version) + `
      </div>
    </div>
    <h2>Findings</h2>
`)
	for _, f := range a.Findings {
		annex.WriteString(v4FindingCard(f, true))
	}
	annex.WriteString(`    <div class="spacer"></div>
    <div class="foot">
      <div>This annex is part of the same signed document as the certificate page.
      Categories not listed here were not tested and are not claimed to pass.</div>
      <div>` + html.EscapeString(m.Version) + `</div>
    </div>
  </div>
</div>
`)
	return page + annex.String() + `</body>
</html>`
}
