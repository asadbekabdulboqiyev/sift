package certificate

// html_v4.go — the ss-cert/v4 printable layout.
//
// v3's layout is frozen forever: its CSS is inside the signed document body, so
// any change would invalidate every certificate already issued. v4 is the fixed
// design instead:
//
//   - page 1 is exactly one A4 landscape sheet in the engraved style: a deep
//     navy rail carrying the brand, the medallion, the grade and the verdict,
//     and an ivory field carrying the assessment and a compact seal;
//   - the annex is split into explicit A4 landscape sheets, each with its own
//     masthead and "page x of y", so a long findings list paginates cleanly.
//
// The signed payload semantics are v3's exactly (canonicalV4 delegates to
// canonicalV3); only the bound document changes.

import (
	"fmt"
	"html"
	"strings"
)

// v4Style is the engraved-document visual system: ivory paper, navy rail, gold
// hairlines, one medallion, generous whitespace. No web fonts, no images.
const v4Style = `
  @page { size: A4 portrait; margin: 0; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: #dfe3ea; }
  body {
    font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Times New Roman", serif;
    color: #0b1f3a; line-height: 1.4;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }
  .sheet {
    position: relative; width: 210mm; max-width: 794px; min-height: 297mm; margin: 8mm auto;
    background: #fbf8ef; color: #0b1f3a; overflow: hidden;
    break-after: page; page-break-after: always;
  }
  .sheet:last-child { break-after: auto; page-break-after: auto; }
  .sheet .side {
    position: absolute; left: 0; top: 0; bottom: 0; width: 88mm;
    background: #0b1f3a; color: #f6efdc; text-align: center; overflow: hidden;
  }
  .sheet .main {
    position: absolute; left: 100mm; right: 13mm; top: 12mm; bottom: 10mm;
    display: flex; flex-direction: column;
  }
  /* The sheet is fixed: long target/scope text must clip before the seal
     (signature, id, validity) is pushed out of the page. */
  .main > * { min-width: 0; }
  .main > .target, .main > .rows, .main > .strip, .main > .fine { min-height: 0; overflow: hidden; }
  .main > .seal { flex-shrink: 0; }
  .sheet:not(.annex)::after {
    content: ""; position: absolute; left: 93mm; right: 5mm; top: 5mm; bottom: 5mm;
    border: 0.4mm solid #a8842c; outline: 0.2mm solid #a8842c; outline-offset: 1.2mm;
    pointer-events: none;
  }
  @media print {
    html, body { background: #fff; }
    .sheet { margin: 0; box-shadow: none; }
  }
  @media screen and (max-width: 1100px) { .sheet { zoom: .6; } }
  @media screen and (max-width: 700px) { .sheet { zoom: .34; } }
  @media print { .sheet { zoom: 1; } }

  /* ---- the navy rail ---- */
  .side .in { position: absolute; inset: 0; padding-top: 14mm; }
  .side .brand { font-size: 21pt; letter-spacing: .42em; padding-left: .42em; font-weight: 400; }
  .side .brand small { display: block; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5pt; letter-spacing: .3em; color: #c9b16a; margin-top: 1mm; }
  .side .emblem { width: 58mm; height: 58mm; margin: 8mm auto 5mm; color: #f6efdc; }
  .side .emblem svg { width: 100%; height: 100%; display: block; }
  .side .emblem .ring { fill: none; stroke: #e8cf85; stroke-width: 0.45; }
  .side .emblem .ring-2 { fill: none; stroke: #f6efdc; stroke-width: 0.2; opacity: .7; }
  .side .emblem .tick { stroke: #e8cf85; stroke-width: 0.2; opacity: .85; }
  .side .emblem .glyph { fill: #f6efdc; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: 22px; font-weight: 700; }
  .side .emblem .sub { fill: #c9b16a; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 3.6px; letter-spacing: 1.1px; }
  .side .grade { font-size: 42pt; line-height: 1; font-weight: 700; color: #f6efdc; }
  .side .grade-l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.6pt; letter-spacing: .3em; text-transform: uppercase; color: #c9b16a; margin-top: 1.2mm; }
  .side .v { font-size: 13pt; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; color: #e8cf85; margin: 5mm 10mm 0; }
  .side .vd { font-style: italic; font-size: 8pt; color: #c8d3e0; margin: 2.4mm 9mm 0; line-height: 1.45; }
  .side .risk { margin-top: 6mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 7pt; letter-spacing: .14em; color: #f6efdc; text-transform: uppercase; }
  .side .risk b { display: block; font-size: 15pt; letter-spacing: 0; color: #e8cf85; margin-top: .6mm; }
  .v-pass { color: #7fc8a0 !important; } .v-fail { color: #e8cf85 !important; } .v-warn { color: #e8cf85 !important; }

  /* ---- the ivory field ---- */
  .micro { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.4pt; letter-spacing: .24em; color: #a8842c; text-transform: uppercase; white-space: nowrap; overflow: hidden; }
  .main h1 { font-size: 25pt; font-weight: 400; line-height: 1.05; margin: 3mm 0 2mm; white-space: nowrap; letter-spacing: .02em; border-left: 1.6mm solid #a8842c; padding-left: 5mm; color: #0b1f3a; }
  .lead { font-style: italic; font-size: 9pt; color: #53606e; margin: 0 0 4mm 6.6mm; }
  .target { font-size: 15pt; font-weight: 700; border-bottom: 0.5mm solid #a8842c; padding: 1mm 0; margin: 0 0 3.4mm; word-break: break-all; }
  .rows { display: flex; justify-content: space-between; gap: 3mm; margin-bottom: 2.6mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6pt; color: #66707c; }
  .rows div { min-width: 0; }
  .rows b { overflow-wrap: anywhere; }
  .rows b { display: block; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: 10.5pt; font-weight: 700; color: #0b1f3a; margin-top: .4mm; }
  .strip { display: flex; border-top: 0.2mm solid #d9cda6; border-bottom: 0.2mm solid #d9cda6; margin-bottom: 2mm; }
  .strip .cell { flex: 1 1 0; text-align: center; padding: 1.4mm 0; border-right: 0.13mm solid #e2dccb; }
  .strip .cell:last-child { border-right: 0; }
  .strip .n { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.5pt; font-weight: 700; color: #0b1f3a; }
  .strip .n.zero { color: #b6bcc2; font-weight: 400; }
  .strip .c { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .14em; text-transform: uppercase; color: #66707c; }
  .fine { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.8pt; color: #66707c; letter-spacing: .05em; margin: 0 0 1mm; }
  .fine b { color: #0b1f3a; }
  .spacer { flex: 1 1 auto; min-height: 0; }

  /* ---- the seal (post-signing values; excluded from the document hash) ---- */
  .seal { border-top: 0.3mm solid #0b1f3a; padding-top: 1.8mm; }
  .seal .cols { display: flex; gap: 5mm; align-items: flex-start; }
  .seal .notes { flex: 1 1 auto; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.8pt; line-height: 1.4; color: #53606e; }
  .seal .notes .h { font-size: 5.4pt; letter-spacing: .16em; text-transform: uppercase; color: #a8842c; margin-bottom: .5mm; }
  .seal .notes code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.8pt; color: #0b1f3a; background: #f2efe4; padding: 0 .7mm; }
  .seal .sign { flex: 0 0 40mm; text-align: center; }
  .seal .stamp { width: 15mm; height: 15mm; margin: 0 auto .6mm; border-radius: 50%; border: 0.5mm double #a8842c; color: #0b1f3a; display: flex; flex-direction: column; align-items: center; justify-content: center; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 3.2pt; letter-spacing: .06em; text-transform: uppercase; line-height: 1.15; background: #fffdf6; }
  .seal .stamp .big { font-size: 4.4pt; letter-spacing: .12em; font-weight: 700; }
  .seal .sigline { border-top: 0.2mm solid #0b1f3a; margin-top: .5mm; padding-top: .5mm; font-size: 5.6pt; }
  .seal .sigline .role { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .1em; text-transform: uppercase; color: #66707c; }
  .seal .finger { margin-top: .8mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.8pt; line-height: 1.25; color: #0b1f3a; word-break: break-all; }
  .seal .finger .l, .footnote .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .1em; text-transform: uppercase; color: #66707c; }
  .seal .prov { margin-top: 1mm; border-top: 0.16mm solid #d9cda6; padding-top: .6mm; }
  .seal .prov .h { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .14em; text-transform: uppercase; color: #a8842c; margin-bottom: .4mm; }
  .seal .prov td { padding: .15mm 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.9pt; color: #0b1f3a; vertical-align: top; }
  .seal .prov td.k { width: 18%; color: #66707c; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .08em; text-transform: uppercase; }
  .seal .prov .ok { color: #1d6b4f; font-weight: 700; }
  .seal .prov .bad { color: #8c2b2b; font-weight: 700; }
  .footnote { margin-top: .8mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.6pt; line-height: 1.3; color: #53606e; word-break: break-all; }
  .pagefoot { margin-top: .6mm; display: flex; flex-wrap: wrap; gap: 0 3mm; justify-content: space-between; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .1em; text-transform: uppercase; color: #8b949d; }
  .pagefoot div { min-width: 0; overflow-wrap: anywhere; }

  /* ---- annex sheets ---- */
  .annex .main { left: 12mm; right: 12mm; top: 10mm; bottom: 9mm; }
  .annex .head { display: flex; align-items: flex-end; justify-content: space-between; gap: 6mm; border-bottom: 0.4mm solid #0b1f3a; padding-bottom: 1.4mm; }
  .annex .head .brand { font-size: 12pt; letter-spacing: .34em; color: #0b1f3a; }
  .annex .head .brand small { display: block; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .26em; color: #a8842c; margin-top: .6mm; }
  .annex .head .meta { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.4pt; letter-spacing: .08em; color: #66707c; text-transform: uppercase; line-height: 1.8; }
  .annex h2 { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.4pt; letter-spacing: .22em; text-transform: uppercase; color: #0b1f3a; margin: 3mm 0 1.4mm; padding-bottom: .6mm; border-bottom: 0.16mm solid #a8842c; }
  .annex .foot { margin-top: 2mm; padding-top: 1.6mm; border-top: 0.16mm solid #d9cda6; display: flex; justify-content: space-between; gap: 6mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.4pt; color: #8b949d; }

  .card { border-left: 1.1mm solid #a8842c; background: #fffdf7; padding: 1.2mm 2.4mm; margin-bottom: 1.3mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; line-height: 1.32; }
  .card.critical { border-color: #a32626; } .card.high { border-color: #a35a26; } .card.medium { border-color: #b8860b; }
  .card.low { border-color: #2d7a55; } .card.info { border-color: #3a6ea5; }
  .card .t { display: flex; gap: 2mm; font-weight: 700; }
  .card .t .sev { flex: 0 0 auto; font-size: 5.4pt; letter-spacing: .08em; text-transform: uppercase; color: #66707c; }
  .card .t .title { flex: 1; }
  .card .t .id { flex: 0 0 auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-weight: 400; color: #66707c; }
  .card .e { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.9pt; color: #45525c; word-break: break-word; }
  .card .e .dim { color: #8b949d; }
  .matrix { display: flex; flex-direction: column; }
  .matrix .c { display: flex; gap: 1.4mm; min-width: 0; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.6pt; border-bottom: 0.13mm solid #e2dccb; padding: .5mm 0; }
  .matrix .c span { flex: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .matrix .c .st { flex: 0 0 auto; font-weight: 700; }
  .matrix .c.pass .st { color: #1d6b4f; } .matrix .c.fail .st { color: #a32626; } .matrix .c.other .st { color: #66707c; }
`

// v4Emblem is the engraved medallion: concentric rings, dense ticks and the
// project monogram. The ticks are drawn with SVG rotate transforms and exact
// decimal angles (multiples of 360/96 = 3.75), never trig: Go and the JS port
// must emit identical text, and sin/cos can differ in the last bit between the
// two runtimes.
func v4Emblem(grade string) string {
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
    <circle class="ring-2" cx="50" cy="50" r="44.5"/>
    ` + ticks.String() + `
    <circle class="ring-2" cx="50" cy="50" r="37.5"/>
    <circle class="ring" cx="50" cy="50" r="35" style="stroke-width:.2"/>
    <text class="glyph" x="50" y="50" text-anchor="middle">` + html.EscapeString(grade) + `</text>
    <text class="sub" x="50" y="62" text-anchor="middle">GRADE</text>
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

// v4FindingHeightMM estimates one finding card's height in millimetres.
const v4CardCharCap = 5200

// v4ClampRunes keeps at most max code points, never splitting one.
func v4ClampRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

// v4CardText is the text one card actually renders. A finding longer than a
// full sheet is truncated with a marker the reader can see: the fixed sheet
// would otherwise clip it silently.
func v4CardText(f Finding) (title, evidence string) {
	title = v4ClampRunes(f.Title, 400)
	room := v4CardCharCap - len([]rune(title))
	if room < 0 {
		room = 0
	}
	evidence = f.Evidence
	if len([]rune(evidence)) > room {
		evidence = v4ClampRunes(evidence, room) + "\n… truncated; the full text is in the signed JSON"
	}
	return title, evidence
}

func v4FindingHeightMM(f Finding, v3 bool) float64 {
	title, evidence := v4CardText(f)
	if !v3 {
		return 5 + 3.2*float64(v4EstimateLines(title+" "+evidence, 130))
	}
	if f.URL != "" {
		title += " " + f.URL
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
		title += " " + strings.Join(meta, " · ")
	}
	if f.PoC != "" {
		evidence += "\npoc: " + f.PoC
	}
	if f.Remediation != "" {
		evidence += "\nfix: " + f.Remediation
	}
	for _, ref := range f.References {
		evidence += "\n" + ref
	}
	title = v4ClampRunes(title, 400)
	evidence = v4ClampRunes(evidence, v4CardCharCap)
	return 3.2 + 3.0*float64(v4EstimateLines(title, 118)+v4EstimateLines(evidence, 124))
}

// v4FindingCard renders one finding as a card.
func v4FindingCard(f Finding, v3 bool) string {
	sev := severityClass(f.Severity)
	cardTitle, cardEvidence := v4CardText(f)
	out := `  <div class="card ` + sev + `">
    <div class="t"><span class="sev">` + html.EscapeString(strings.ToUpper(strings.TrimSpace(f.Severity))) +
		`</span><span class="title">` + html.EscapeString(cardTitle)
	if v3 && f.URL != "" {
		out += ` <span class="dim">· ` + html.EscapeString(f.URL) + `</span>`
	}
	out += `</span><span class="id">` + html.EscapeString(f.ID) + `</span></div>`
	if cardEvidence != "" {
		out += `
    <div class="e">` + html.EscapeString(cardEvidence) + `</div>`
	}
	var meta []string
	if v3 {
		if f.CWE != "" {
			meta = append(meta, f.CWE)
		}
		if f.Parameter != "" {
			meta = append(meta, "param: "+f.Parameter)
		}
		if f.Confidence != "" {
			meta = append(meta, "confidence: "+f.Confidence)
		}
		if f.PoC != "" {
			meta = append(meta, "poc: "+f.PoC)
		}
		if f.Remediation != "" {
			meta = append(meta, "fix: "+f.Remediation)
		}
		meta = append(meta, f.References...)
	}
	if len(meta) > 0 {
		metaText := v4ClampRunes(strings.Join(meta, " · "), 800)
		out += `
    <div class="e dim">` + html.EscapeString(metaText) + `</div>`
	}
	return out + `
  </div>
`
}

// RenderHTMLMetaV4 renders the ss-cert/v4 layout: one fixed A4 landscape
// certificate page with the engraved rail and a compact seal, then one A4
// landscape sheet per annex chunk.
func RenderHTMLMetaV4(a Assessment, m DocumentMeta) string {
	version := strings.TrimSpace(m.Version)
	if version == "" {
		version = VersionV4
	}
	signedAt := m.SignedAt
	if strings.TrimSpace(signedAt) == "" {
		signedAt = a.SignedAt
	}
	v3 := version == VersionV3 || version == VersionV4 || version == VersionV5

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
	if (version == VersionV4 || version == VersionV5) && a.Profile == "templates" {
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

  <div class="side">
    <div class="in">
      <div class="brand">SIFT<small>Evidence protocol</small></div>
      <div class="emblem">` + v4Emblem(grade) + `</div>
      <div class="v ` + verdictTone + `">` + html.EscapeString(verdictHead) + `</div>
      <div class="vd">` + html.EscapeString(verdictDetail) + `</div>
      <div class="risk">Risk score<b>` + fmt.Sprintf("%d/100", a.RiskScore) + `</b></div>
    </div>
  </div>

  <div class="main">

    <div class="micro">SIFT &middot; SECURITY ASSESSMENT CERTIFICATE &middot; ` + html.EscapeString(version) + ` &middot; ED25519 SEALED</div>

    <h1>Security Assessment Certificate</h1>
    <div class="lead">Recording the scope, the measured result and the evidence hash of one assessment.</div>

    <div class="target">` + html.EscapeString(displayOrDash(a.Target)) + `</div>

    <div class="rows">
      <div>ISSUER<b>` + html.EscapeString(displayOrDash(a.Issuer)) + `</b></div>
      <div>SEALED<b>` + html.EscapeString(displayTime(a.SignedAt)) + `</b></div>
      <div>SCOPE<b>` + html.EscapeString(displayOrDash(a.Scope)) + `</b></div>
      <div>DURATION<b>` + html.EscapeString(displayOrDash(a.Duration)) + `</b></div>
      <div>TOOL<b>` + html.EscapeString(displayOrDash(strings.TrimSpace(a.Tool+" "+a.ToolVersion))) + `</b></div>
      <div>ANNEX<b>` + map[bool]string{true: "included", false: "none"}[hasAnnex] + `</b></div>
    </div>

    <div class="strip">
      <div class="cell"><div class="n">` + fmt.Sprintf("%d", total) + `</div><div class="c">Findings</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Critical) + `">` + fmt.Sprintf("%d", a.Counts.Critical) + `</div><div class="c">Critical</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.High) + `">` + fmt.Sprintf("%d", a.Counts.High) + `</div><div class="c">High</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Medium) + `">` + fmt.Sprintf("%d", a.Counts.Medium) + `</div><div class="c">Medium</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Low) + `">` + fmt.Sprintf("%d", a.Counts.Low) + `</div><div class="c">Low</div></div>
      <div class="cell"><div class="n` + zeroClass(a.Counts.Info) + `">` + fmt.Sprintf("%d", a.Counts.Info) + `</div><div class="c">Info</div></div>
      <div class="cell"><div class="n">` + owaspText + `</div><div class="c">OWASP Top 10</div></div>
    </div>
` + capacityLine + `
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
        <div>Sift &middot; ` + html.EscapeString(version) + `</div>
        <div>` + html.EscapeString(displayOrDash(a.Target)) + `</div>
      </div>
    </div>

  </div>
</div>
`

	if !hasAnnex {
		return page1 + `</body>
</html>`
	}

	type annexSheet struct {
		findings []Finding
		comps    []ComplianceResult
	}
	const annexBudget = 152.0
	var sheets []annexSheet
	var cur annexSheet
	used := 0.0
	for _, f := range a.Findings {
		h := v4FindingHeightMM(f, v3)
		if (len(cur.findings) > 0 || len(cur.comps) > 0) && used+h > annexBudget {
			sheets = append(sheets, cur)
			cur = annexSheet{}
			used = 0
		}
		cur.findings = append(cur.findings, f)
		used += h
	}
	compStarted := false
	for _, ctl := range a.Compliance {
		need := 3.4
		if !compStarted {
			need = 9.0 + 3.4
		}
		if (len(cur.findings) > 0 || len(cur.comps) > 0) && used+need > annexBudget {
			sheets = append(sheets, cur)
			cur = annexSheet{}
			used = 0
			need = 9.0 + 3.4
		}
		cur.comps = append(cur.comps, ctl)
		used += need
		compStarted = true
	}
	if len(cur.findings) > 0 || len(cur.comps) > 0 {
		sheets = append(sheets, cur)
	}
	totalSheets := len(sheets)
	var annex strings.Builder
	sheet := 0
	annexHead := func(kind string) {
		sheet++
		annex.WriteString(`<div class="sheet annex">
  <div class="main">
    <div class="head">
      <div class="brand">SIFT<small>Annex to the certificate</small></div>
      <div class="meta">
        ` + html.EscapeString(displayOrDash(a.Target)) + ` &middot; ` + html.EscapeString(displayTime(a.SignedAt)) + `<br>
        ` + kind + ` &middot; page ` + fmt.Sprintf("%d of %d", sheet+1, totalSheets+1) + `
      </div>
    </div>
`)
	}
	annexFoot := func() {
		annex.WriteString(`    <div class="spacer"></div>
    <div class="foot">
      <div>This annex is part of the same signed document as the certificate page.
      Categories not listed here were not tested and are not claimed to pass.</div>
      <div>` + html.EscapeString(version) + `</div>
    </div>
  </div>
</div>
`)
	}
	for _, sh := range sheets {
		kind := "Findings"
		if len(sh.findings) == 0 {
			kind = "Compliance"
		} else if len(sh.comps) > 0 {
			kind = "Findings &amp; compliance"
		}
		annexHead(kind)
		if len(sh.findings) > 0 {
			annex.WriteString(`    <h2>Findings</h2>
`)
			for _, f := range sh.findings {
				annex.WriteString(v4FindingCard(f, v3))
			}
		}
		if len(sh.comps) > 0 {
			annex.WriteString(`    <h2>Compliance mapping</h2>
    <div class="matrix">
`)
			for _, ctl := range sh.comps {
				cls := "other"
				switch statusClass(ctl.Status) {
				case "pass":
					cls = "pass"
				case "fail":
					cls = "fail"
				}
				annex.WriteString(`      <div class="c ` + cls + `"><span>` + html.EscapeString(ctl.Framework) + ` &middot; ` + html.EscapeString(ctl.ID) + ` &middot; ` + html.EscapeString(ctl.Title) + `</span><span class="st">` + html.EscapeString(strings.ToUpper(strings.TrimSpace(ctl.Status))) + `</span></div>
`)
			}
			annex.WriteString(`    </div>
`)
		}
		annexFoot()
	}

	return page1 + annex.String() + `</body>
</html>`
}
