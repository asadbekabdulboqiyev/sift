package certificate

// html_v4.go — the ss-cert/v4 printable layout.
//
// v3's layout is frozen forever: its CSS is inside the signed document body, so
// any change would invalidate every certificate already issued. v4 is the fixed
// design instead:
//
//   - page 1 is exactly one A4 sheet with a sparse, engraved look and a seal
//     compact enough to stay inside the printed frame;
//   - the annex is split into explicit A4 sheets, each with its own masthead,
//     rule, table header and "page x of y" footer, so a long findings list
//     paginates cleanly instead of flowing into an unbounded sheet.
//
// The signed payload semantics are v3's exactly (canonicalV4 delegates to
// canonicalV3); only the bound document changes.

import (
	"fmt"
	"html"
	"strings"
)

// v4Style is the engraved-document visual system: ivory paper, ink type, gold
// hairlines, one medallion, generous whitespace. No web fonts, no images.
const v4Style = `
  @page { size: A4 portrait; margin: 0; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: #e9e5dc; }
  body {
    font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Times New Roman", serif;
    color: #14181d; line-height: 1.4;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }
  .sheet {
    position: relative; width: 210mm; height: 297mm; margin: 8mm auto;
    background:
      radial-gradient(120% 90% at 50% 0%, rgba(154,123,45,.05), transparent 60%),
      radial-gradient(120% 90% at 50% 100%, rgba(20,24,29,.05), transparent 55%),
      #faf7f0;
    box-shadow: 0 10px 34px rgba(10,20,40,.22);
    padding: 13mm 15mm 10mm; display: flex; flex-direction: column; overflow: hidden;
    break-after: page; page-break-after: always;
  }
  .sheet:last-child { break-after: auto; page-break-after: auto; }
  .sheet::before { content: ""; position: absolute; inset: 5mm; border: 0.5mm solid #14181d; pointer-events: none; }
  .sheet::after { content: ""; position: absolute; inset: 6.6mm; border: 0.16mm solid #9a7b2d; pointer-events: none; }
  @media print {
    html, body { background: #fff; }
    .sheet { margin: 0; box-shadow: none; }
  }
  @media screen and (max-width: 780px) {
    .sheet { width: auto; height: auto; min-height: 0; margin: 0 0 6mm; padding: 8mm; box-shadow: none; overflow: visible; }
    .seal .cols { display: block; }
    .hero h1 { font-size: 20pt; }
  }

  /* ---- masthead ---- */
  .masthead { display: flex; align-items: flex-start; justify-content: space-between; gap: 8mm; }
  .brand { font-size: 15pt; font-weight: 700; letter-spacing: .42em; color: #14181d; }
  .brand span { display: block; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.6pt; letter-spacing: .30em; color: #9a7b2d; margin-top: 1.2mm; }
  .meta { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.8pt; letter-spacing: .10em; color: #6f7684; text-transform: uppercase; line-height: 1.9; }
  .meta b { color: #14181d; font-weight: 600; }
  .rule-double { margin-top: 5mm; border-top: 0.5mm solid #14181d; border-bottom: 0.16mm solid #9a7b2d; height: 1.4mm; }

  /* ---- hero ---- */
  .hero { text-align: center; margin: 7mm 0 4mm; }
  .emblem { width: 34mm; height: 34mm; margin: 0 auto 4mm; color: #14181d; }
  .emblem svg { width: 100%; height: 100%; display: block; }
  .emblem .ring { fill: none; stroke: #14181d; stroke-width: 0.5; }
  .emblem .ring-gold { fill: none; stroke: #9a7b2d; stroke-width: 0.28; }
  .emblem .tick { stroke: #14181d; stroke-width: 0.22; opacity: .75; }
  .emblem .glyph { fill: #14181d; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: 21px; font-weight: 700; letter-spacing: .04em; }
  .hero h1 { font-size: 23pt; line-height: 1.1; margin: 0; letter-spacing: .10em; text-transform: uppercase; color: #14181d; font-weight: 500; }
  .hero .kicker { margin-top: 2.2mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; letter-spacing: .26em; text-transform: uppercase; color: #6f7684; }

  /* ---- verdict ---- */
  .verdict { margin: 5mm 0 3mm; text-align: center; }
  .verdict .grade-row { display: flex; align-items: baseline; justify-content: center; gap: 4mm; }
  .verdict .grade { font-size: 30pt; font-weight: 700; color: #14181d; line-height: 1; }
  .verdict .grade-l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6pt; letter-spacing: .24em; text-transform: uppercase; color: #6f7684; }
  .verdict .v { font-size: 12.5pt; letter-spacing: .22em; text-transform: uppercase; font-weight: 700; margin-top: 2.4mm; }
  .verdict .vd { font-size: 8.6pt; color: #45525c; margin-top: 1mm; font-style: italic; }
  .verdict .target { margin-top: 2mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 7.2pt; color: #14181d; word-break: break-all; }
  .v-pass { color: #1d6b4f; } .v-fail { color: #8c2b2b; } .v-warn { color: #8a5a12; }

  /* ---- data strip ---- */
  .strip { display: flex; justify-content: space-between; gap: 4mm; margin: 2mm 0 1mm; }
  .cell { flex: 1 1 0; text-align: center; border-right: 0.16mm solid #d8cfae; }
  .cell:last-child { border-right: 0; }
  .cell .n { font-size: 12pt; font-weight: 700; color: #14181d; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .cell .n.zero { color: #b6bcc2; font-weight: 400; }
  .cell .c { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5pt; letter-spacing: .14em; text-transform: uppercase; color: #6f7684; margin-top: .4mm; }
  .fine { text-align: center; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 6.2pt; color: #6f7684; letter-spacing: .06em; margin: 1.6mm 0 0; }
  .fine b { color: #14181d; font-weight: 600; }

  .spacer { flex: 1 1 auto; min-height: 0; }

  /* ---- seal (required values, as small and quiet as allowed) ---- */
  .seal { border-top: 0.3mm solid #14181d; padding-top: 2mm; }
  .seal .cols { display: flex; gap: 5mm; align-items: flex-start; }
  .seal .notes { flex: 1 1 auto; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.9pt; line-height: 1.35; color: #45525c; }
  .seal .notes .h { font-size: 5.6pt; letter-spacing: .16em; text-transform: uppercase; color: #9a7b2d; margin-bottom: .6mm; }
  .seal .notes code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 6pt; color: #14181d; background: #f2efe4; padding: 0 .7mm; }
  .seal .sign { flex: 0 0 44mm; text-align: center; }
  .seal .stamp { width: 15mm; height: 15mm; margin: 0 auto .8mm; border-radius: 50%; border: 0.5mm double #9a7b2d; color: #14181d; transform: rotate(-7deg); display: flex; flex-direction: column; align-items: center; justify-content: center; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4pt; letter-spacing: .1em; text-transform: uppercase; line-height: 1.2; background: #fffdf6; }
  .seal .stamp .big { font-size: 5.4pt; letter-spacing: .2em; font-weight: 700; }
  .seal .sigline { border-top: 0.2mm solid #14181d; margin-top: .6mm; padding-top: .6mm; font-size: 5.8pt; }
  .seal .sigline .role { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5pt; letter-spacing: .1em; text-transform: uppercase; color: #6f7684; }
  .seal .finger { margin-top: 1mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.9pt; line-height: 1.25; color: #14181d; word-break: break-all; }
  .seal .finger .l, .footnote .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.6pt; letter-spacing: .1em; text-transform: uppercase; color: #6f7684; }
  .seal .prov { margin-top: 1.2mm; border-top: 0.16mm solid #d8cfae; padding-top: .8mm; }
  .seal .prov .h { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.4pt; letter-spacing: .14em; text-transform: uppercase; color: #9a7b2d; margin-bottom: .5mm; }
  .seal .prov td { padding: .2mm 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5pt; color: #14181d; vertical-align: top; }
  .seal .prov td.k { width: 19%; color: #6f7684; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.6pt; letter-spacing: .08em; text-transform: uppercase; }
  .seal .prov .ok { color: #1d6b4f; font-weight: 700; }
  .seal .prov .bad { color: #8c2b2b; font-weight: 700; }
  .footnote { margin-top: 1mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.7pt; line-height: 1.3; color: #45525c; word-break: break-all; }
  .pagefoot { margin-top: .8mm; display: flex; justify-content: space-between; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.6pt; letter-spacing: .1em; text-transform: uppercase; color: #8b949d; }

  /* ---- annex sheets ---- */
  .annexhead { display: flex; align-items: flex-end; justify-content: space-between; gap: 8mm; }
  .annexhead .brand { font-size: 10pt; }
  .annexhead .meta { max-width: 95mm; }
  .annexfoot { margin-top: 3mm; padding-top: 2mm; border-top: 0.16mm solid #d8cfae; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.9pt; line-height: 1.4; color: #7a8590; display: flex; justify-content: space-between; gap: 6mm; }
  h2 { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; letter-spacing: .2em; text-transform: uppercase; color: #14181d; margin: 3mm 0 1.2mm; padding-bottom: .7mm; border-bottom: 0.16mm solid #9a7b2d; }
  table { width: 100%; border-collapse: collapse; }
  .findings th, .findings td { text-align: left; padding: .9mm 1.2mm; font-size: 7.4pt; vertical-align: top; border-bottom: 0.13mm solid #e6e1d3; }
  .findings th { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.8pt; letter-spacing: .12em; text-transform: uppercase; color: #6f7684; font-weight: 600; }
  .findings td.sev { width: 15mm; white-space: nowrap; }
  .findings td.id { width: 19mm; text-align: right; }
  .badge { display: inline-block; padding: .2mm 1.2mm; border-radius: .8mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.4pt; font-weight: 700; letter-spacing: .06em; }
  .b-critical { background: #f7dede; color: #8c2b2b; }
  .b-high { background: #f9e4d8; color: #8c3f2b; }
  .b-medium { background: #fbf0d2; color: #8a5a12; }
  .b-low { background: #dfeee2; color: #1d6b4f; }
  .b-info { background: #e0e9f2; color: #14181d; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .dim { color: #6f7684; }
  .status { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6pt; font-weight: 700; letter-spacing: .06em; white-space: nowrap; }
  .s-pass { color: #1d6b4f; } .s-fail { color: #8c2b2b; } .s-not-tested, .s-skip { color: #6f7684; }
`

// v4Emblem is the engraved medallion: concentric rings, dense ticks and the
// project monogram. The ticks are drawn with SVG rotate transforms and exact
// decimal angles (multiples of 360/96 = 3.75), never trig: Go and the JS port
// must emit identical text, and sin/cos can differ in the last bit between the
// two runtimes.
func v4Emblem() string {
	var ticks strings.Builder
	const n = 96
	for i := 0; i < n; i++ {
		angle := float64(i) * 360.0 / n
		y2 := "6.5"
		if i%8 == 0 {
			y2 = "9.5"
		}
		fmt.Fprintf(&ticks, `<line class="tick" x1="50" y1="4" x2="50" y2="%s" transform="rotate(%.2f 50 50)"/>`, y2, angle)
	}
	return `<svg viewBox="0 0 100 100" aria-hidden="true">
    <circle class="ring" cx="50" cy="50" r="48"/>
    <circle class="ring-gold" cx="50" cy="50" r="45"/>
    ` + ticks.String() + `
    <circle class="ring-gold" cx="50" cy="50" r="38"/>
    <circle class="ring" cx="50" cy="50" r="35" style="stroke-width:.22"/>
    <text class="glyph" x="50" y="52" text-anchor="middle">S</text>
  </svg>`
}

// v4EstimateLines estimates how many lines a cell's text occupies.
func v4EstimateLines(s string, charsPerLine int) int {
	n := 0
	for _, line := range strings.Split(s, "\n") {
		runes := len([]rune(line))
		l := (runes + charsPerLine - 1) / charsPerLine
		if l < 1 {
			l = 1
		}
		n += l
	}
	return n
}

// v4FindingHeightMM estimates one findings row's height in millimetres.
func v4FindingHeightMM(f Finding, v3 bool) float64 {
	if !v3 {
		return 5 + 3.2*float64(v4EstimateLines(f.Title+" "+f.Evidence, 90))
	}
	title := f.Title
	if f.URL != "" {
		title += "\n" + f.URL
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
		title += "\n" + strings.Join(meta, " · ")
	}
	evidence := f.Evidence
	if f.PoC != "" {
		evidence += "\npoc: " + f.PoC
	}
	if f.Remediation != "" {
		evidence += "\nfix: " + f.Remediation
	}
	for _, ref := range f.References {
		evidence += "\n" + ref
	}
	return 2.4 + 3.1*float64(v4EstimateLines(title, 60)+v4EstimateLines(evidence, 62))
}

// v4ChunkFindings splits findings into sheets by estimated height.
func v4ChunkFindings(findings []Finding, v3 bool, budgetMM float64) [][]Finding {
	var sheets [][]Finding
	var cur []Finding
	used := 0.0
	for _, f := range findings {
		h := v4FindingHeightMM(f, v3)
		if len(cur) > 0 && used+h > budgetMM {
			sheets = append(sheets, cur)
			cur = nil
			used = 0
		}
		cur = append(cur, f)
		used += h
	}
	if len(cur) > 0 {
		sheets = append(sheets, cur)
	}
	return sheets
}

func v4ChunkCompliance(comps []ComplianceResult, budgetMM float64) [][]ComplianceResult {
	const per = 4.0
	max := int(budgetMM / per)
	if max < 1 {
		max = 1
	}
	var sheets [][]ComplianceResult
	for len(comps) > max {
		sheets = append(sheets, comps[:max])
		comps = comps[max:]
	}
	if len(comps) > 0 {
		sheets = append(sheets, comps)
	}
	return sheets
}

// v4FindingRow renders one findings row exactly like the v3 row.
func v4FindingRow(f Finding, v3 bool) string {
	badge := fmt.Sprintf("<span class=\"badge b-%s\">%s</span>",
		severityClass(f.Severity), html.EscapeString(strings.ToUpper(strings.TrimSpace(f.Severity))))
	if !v3 {
		return fmt.Sprintf("      <tr><td class=\"sev\">%s</td><td>%s</td><td class=\"mono dim\">%s</td><td class=\"mono dim id\">%s</td></tr>\n",
			badge, html.EscapeString(f.Title), html.EscapeString(f.Evidence), html.EscapeString(f.ID))
	}
	title := html.EscapeString(f.Title)
	if f.URL != "" {
		title += `<br><span class="mono dim">` + html.EscapeString(f.URL) + `</span>`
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
		title += `<br><span class="mono dim">` + html.EscapeString(strings.Join(meta, " · ")) + `</span>`
	}
	evidence := html.EscapeString(f.Evidence)
	if f.PoC != "" {
		evidence += `<br><span class="mono dim">poc: ` + html.EscapeString(f.PoC) + `</span>`
	}
	if f.Remediation != "" {
		evidence += `<br><span class="mono dim">fix: ` + html.EscapeString(f.Remediation) + `</span>`
	}
	for _, ref := range f.References {
		evidence += `<br><span class="mono dim">` + html.EscapeString(ref) + `</span>`
	}
	return fmt.Sprintf("      <tr><td class=\"sev\">%s</td><td>%s</td><td class=\"mono dim\">%s</td><td class=\"mono dim id\">%s</td></tr>\n",
		badge, title, evidence, html.EscapeString(f.ID))
}

// RenderHTMLMetaV4 renders the ss-cert/v4 layout: one fixed A4 certificate page
// with an engraved look and a compact seal, then one A4 sheet per annex chunk.
func RenderHTMLMetaV4(a Assessment, m DocumentMeta) string {
	version := strings.TrimSpace(m.Version)
	if version == "" {
		version = VersionV4
	}
	signedAt := m.SignedAt
	if strings.TrimSpace(signedAt) == "" {
		signedAt = a.SignedAt
	}
	v3 := version == VersionV3 || version == VersionV4

	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	grade := strings.TrimSpace(a.Grade)
	if grade == "" {
		grade = "—"
	}
	verdict := strings.TrimSpace(a.Verdict)
	if verdict == "" {
		verdict = "—"
	}
	verdictHead, verdictDetail, verdictTone := splitVerdict(verdict)
	owaspText := fmt.Sprintf("%d/10", a.OWASPPass)
	if version == VersionV4 && a.Profile == "templates" {
		owaspText = "not assessed"
	}
	hasAnnex := len(a.Findings) > 0 || len(a.Compliance) > 0
	certID := strings.TrimSpace(m.CertificateID)
	if certID == "" {
		certID = "assigned on signing"
	}

	capacityLine := ""
	if a.Capacity != nil {
		cap := a.Capacity
		basis := "extrapolated"
		if cap.Measured {
			basis = "measured"
		}
		capNum := func(v float64) string {
			if v <= 0 {
				return "&mdash;"
			}
			return fmt.Sprintf("%.0f", v)
		}
		capacityLine = `<p class="fine">CAPACITY <b>` + capNum(cap.MaxSafeRPS) + ` req/s safe</b> · crash at <b>` + capNum(cap.CrashRPS) + ` req/s</b> (` + basis + `) · <b>` + fmt.Sprintf("%d", cap.CrashUsers) + ` users</b> · ` + html.EscapeString(displayOrDash(cap.Source)) + `</p>`
	}

	page1 := `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift — Security Assessment Certificate</title>
<style>` + v4Style + `</style>
</head>
<body>
<div class="sheet">

  <div class="masthead">
    <div class="brand">SIFT<span>Evidence protocol</span></div>
    <div class="meta">
      Format <b>` + html.EscapeString(version) + `</b><br>
      Ed25519 <b>· offline verification</b><br>
      Issued <b>` + html.EscapeString(displayTime(a.SignedAt)) + `</b>
    </div>
  </div>
  <div class="rule-double"></div>

  <div class="hero">
    <div class="emblem">` + v4Emblem() + `</div>
    <h1>Security Assessment Certificate</h1>
    <div class="kicker">` + html.EscapeString(displayOrDash(a.Issuer)) + ` &middot; sealed ` + html.EscapeString(displayTime(a.SignedAt)) + `</div>
  </div>

  <div class="verdict">
    <div class="grade-row"><div class="grade">` + html.EscapeString(grade) + `</div><div class="grade-l">Grade</div></div>
    <div class="v ` + verdictTone + `">` + html.EscapeString(verdictHead) + `</div>
    ` + verdictDetailHTML(verdictDetail) + `
    <div class="target">` + html.EscapeString(displayOrDash(a.Target)) + `</div>
  </div>

  <div class="strip">
    <div class="cell"><div class="n">` + fmt.Sprintf("%d/100", a.RiskScore) + `</div><div class="c">Risk score</div></div>
    <div class="cell"><div class="n">` + fmt.Sprintf("%d", total) + `</div><div class="c">Findings</div></div>
    <div class="cell"><div class="n">` + owaspText + `</div><div class="c">OWASP Top 10</div></div>
    <div class="cell"><div class="n">` + fmt.Sprintf("%d", len(a.Covered)) + `</div><div class="c">Tested families</div></div>
    <div class="cell"><div class="n">` + html.EscapeString(displayOrDash(a.Duration)) + `</div><div class="c">Duration</div></div>
  </div>
  <p class="fine">SEVERITY <b>C` + fmt.Sprintf("%d", a.Counts.Critical) + `</b> · <b>H` + fmt.Sprintf("%d", a.Counts.High) + `</b> · <b>M` + fmt.Sprintf("%d", a.Counts.Medium) + `</b> · <b>L` + fmt.Sprintf("%d", a.Counts.Low) + `</b> · <b>I` + fmt.Sprintf("%d", a.Counts.Info) + `</b> &nbsp;&nbsp;·&nbsp;&nbsp; SCOPE ` + html.EscapeString(displayOrDash(a.Scope)) + ` &nbsp;&nbsp;·&nbsp;&nbsp; TOOL ` + html.EscapeString(displayOrDash(strings.TrimSpace(a.Tool+" "+a.ToolVersion))) + ` &nbsp;&nbsp;·&nbsp;&nbsp; ANNEX ` + map[bool]string{true: "INCLUDED", false: "NONE"}[hasAnnex] + `</p>
` + capacityLine + `

  <div class="spacer"></div>

  <div class="seal">
    <div class="cols">
      <div class="notes">
        <div class="h">What this document proves</div>
        This assessment was sealed by the signing key below, and this page is the
        sealed document: any edit to one byte fails verification. It does not prove
        the target is secure or that the signer is an authority you trust.
        <div class="h" style="margin-top:1.4mm">How to verify</div>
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
          <div class="role">Issuer of record &middot; sealed ` + html.EscapeString(displayTime(signedAt)) + `</div>
        </div>
        <div class="finger">
          <div class="l">Signer key fingerprint (SHA-256)</div>
          ` + html.EscapeString(groupHex(m.PublicKey, 4)) + `
        </div>
        ` + certHTMLQRBlock(m, a) + `
      </div>
    </div>
    ` + certHTMLDataBlock(m) + `
    ` + certHTMLProvenance(m) + `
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
      <div>Sift &middot; ` + html.EscapeString(version) + `</div>
      <div>` + html.EscapeString(displayOrDash(a.Target)) + `</div>
    </div>
  </div>

</div>
`

	if !hasAnnex {
		return page1 + `</body>
</html>`
	}

	findings := v4ChunkFindings(a.Findings, v3, 205)
	comps := v4ChunkCompliance(a.Compliance, 205)
	totalSheets := len(findings) + len(comps)
	var annex strings.Builder
	sheet := 0
	annexHead := func(kind string) {
		sheet++
		annex.WriteString(`<div class="sheet">
  <div class="annexhead">
    <div class="brand">SIFT<span>Annex to the certificate</span></div>
    <div class="meta">
      ` + html.EscapeString(displayOrDash(a.Target)) + `<br>
      ` + html.EscapeString(displayTime(a.SignedAt)) + ` &middot; ` + kind + `<br>
      page ` + fmt.Sprintf("%d of %d", sheet+1, totalSheets+1) + `
    </div>
  </div>
  <div class="rule-double"></div>
`)
	}
	annexFoot := func() {
		annex.WriteString(`  <div class="spacer"></div>
  <div class="annexfoot">
    <div>This annex is part of the same signed document as the certificate page.
    Categories not listed here were not tested and are not claimed to pass.</div>
    <div>Sift &middot; ` + html.EscapeString(version) + `</div>
  </div>
</div>
`)
	}
	for _, chunk := range findings {
		annexHead("findings")
		annex.WriteString(`  <h2 style="margin-top:3mm">Findings</h2>
  <table class="findings">
    <thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th style="text-align:right">ID</th></tr></thead>
    <tbody>
`)
		for _, f := range chunk {
			annex.WriteString(v4FindingRow(f, v3))
		}
		annex.WriteString(`    </tbody>
  </table>
`)
		annexFoot()
	}
	for _, chunk := range comps {
		annexHead("compliance")
		annex.WriteString(`  <h2 style="margin-top:3mm">Compliance mapping</h2>
  <table class="findings">
    <thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th></tr></thead>
    <tbody>
`)
		for _, ctl := range chunk {
			fmt.Fprintf(&annex, "      <tr><td>%s</td><td class=\"mono dim\">%s</td><td>%s</td><td class=\"status s-%s\">%s</td></tr>\n",
				html.EscapeString(ctl.Framework), html.EscapeString(ctl.ID), html.EscapeString(ctl.Title),
				statusClass(ctl.Status), html.EscapeString(strings.ToUpper(strings.TrimSpace(ctl.Status))))
		}
		annex.WriteString(`    </tbody>
  </table>
`)
		annexFoot()
	}

	return page1 + annex.String() + `</body>
</html>`
}
