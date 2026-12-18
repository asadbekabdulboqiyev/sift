package audit360

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

func audit360QRPayload(r *Audit360Report) string {
	if r == nil {
		return ""
	}
	payload := map[string]any{"v": 1, "type": "sift.audit360.report", "id": strings.TrimSpace(r.CertificateID), "sha256": strings.TrimSpace(r.RawEvidenceHash), "target": strings.TrimSpace(r.TargetURL), "ts": strings.TrimSpace(r.Timestamp), "score": r.ResilienceScore, "risk": strings.TrimSpace(r.RiskLevel)}
	b, _ := json.Marshal(payload)
	if len(b) > 280 {
		payload = map[string]any{"v": 1, "type": "sift.audit360.report", "id": strings.TrimSpace(r.CertificateID), "sha256": strings.TrimSpace(r.RawEvidenceHash)}
		b, _ = json.Marshal(payload)
	}
	return string(b)
}

// sealDigestHex is the SHA-256 of the canonical sealed payload, hex encoded:
// the digest every signature in this document is made over. "unavailable" when
// the report cannot be canonicalized.
func sealDigestHex(r *Audit360Report) string {
	if r == nil {
		return "unavailable"
	}
	payload, err := canonicalSealPayload(r)
	if err != nil {
		return "unavailable"
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// quorumSignoffs returns the quorum approval ids recorded in the report's
// notes. The sealed schema has no quorum field yet, so only a documented
// "quorum approval: <id>" note counts and nothing is inferred from free text.
func quorumSignoffs(r *Audit360Report) []string {
	if r == nil {
		return nil
	}
	var ids []string
	for _, n := range r.Notes {
		if id, ok := strings.CutPrefix(strings.TrimSpace(n), "quorum approval: "); ok {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// RenderHTML returns a self-contained, professional, print-ready HTML document
// for a sealed Sift 360° audit report. It includes integrity/signature fields
// (certificate id, VPMP signature, evidence hash, signer public key when
// present in notes) so the document can be shared as a signed report artifact.
func RenderHTML(r *Audit360Report) string {
	if r == nil {
		return "<!doctype html><html><body><p>No audit360 report.</p></body></html>"
	}

	pubKey := extractSignerPublicKey(r.Notes)
	sig := strings.TrimSpace(r.VPMPSignature)
	certID := strings.TrimSpace(r.CertificateID)
	if certID == "" {
		certID = "unavailable"
	}
	sigState := "Unavailable"
	sigClass := "warn"
	if sig != "" {
		sigState = "Present (VPMP Ed25519 seal)"
		sigClass = "ok"
	}
	qrURI, _ := sealqr.DataURI(audit360QRPayload(r), sealqr.ECM, 4)
	qrBlock := ""
	if qrURI != "" {
		qrBlock = `<div style="text-align:center"><div class="muted" style="font-size:11px;margin-bottom:6px">Verification QR</div><img src="` + qrURI + `" alt="QR" width="132" height="132" style="border:1px solid #e5e7eb;border-radius:8px;background:#fff"/><div class="muted" style="font-size:11px;margin-top:6px">Scan for reference (ID + evidence hash)<br>Verify file: <code>sift audit360 verify report.json</code><br>Or open dashboard <code>/verify</code> and upload this report.</div></div>`
	}

	target := displayDash(strings.TrimSpace(r.TargetURL))
	ts := displayDash(strings.TrimSpace(r.Timestamp))
	risk := displayDash(strings.TrimSpace(r.RiskLevel))
	sev := strings.ToLower(strings.TrimSpace(r.RiskLevel))
	riskClass := "warn"
	if strings.Contains(sev, "low") {
		riskClass = "ok"
	} else if strings.Contains(sev, "critical") || strings.Contains(sev, "high") {
		riskClass = "bad"
	}

	scoresHTML := renderScores(r.Scores, r.ResilienceScore)
	findingsHTML := renderFindings(r.Findings)
	notesHTML := renderList(r.Notes)
	capHTML := renderCapacity(r)
	configHTML := renderConfig(r.TestConfiguration)

	sealDigest := sealDigestHex(r)
	quorumText := "not recorded in this report"
	if ids := quorumSignoffs(r); len(ids) > 0 {
		quorumText = strings.Join(ids, ", ")
	}
	rawHash := displayDash(strings.TrimSpace(r.RawEvidenceHash))
	rawFmt := displayDash(strings.TrimSpace(r.RawEvidenceFormat))
	scoringVer := displayDash(strings.TrimSpace(r.ScoringVersion))
	dur := fmt.Sprintf("%d ms", r.DurationMS)
	if r.DurationMS <= 0 {
		dur = "—"
	}

	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift 360° Signed Audit Report — ` + html.EscapeString(certID) + `</title>
<style>
:root{
  --bg:#f4f7fb; --card:#ffffff; --ink:#0f172a; --muted:#475569; --line:#dbe3ee;
  --brand:#0b3b66; --brand2:#0e7490; --ok:#166534; --okbg:#ecfdf3; --warn:#92400e; --warnbg:#fffbeb; --bad:#991b1b; --badbg:#fef2f2;
}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(180deg,#eef4fb 0%,var(--bg) 180px);color:var(--ink);font:14px/1.55 "Inter","Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:980px;margin:28px auto;padding:0 18px}
.doc{position:relative;background:var(--card);border:1px solid #c3d0e0;border-radius:4px;box-shadow:0 12px 40px rgba(15,23,42,.08);overflow:hidden}
.doc::before{content:"";position:absolute;inset:7px;border:1px solid var(--brand);pointer-events:none;z-index:4}
.doc::after{content:"";position:absolute;inset:10px;border:1px solid rgba(14,116,144,.45);pointer-events:none;z-index:4}
.hero{position:relative;padding:36px 34px 26px;background:linear-gradient(135deg,var(--brand),#12395f 55%,var(--brand2));color:#fff}
.kicker{font-size:11px;letter-spacing:.22em;text-transform:uppercase;opacity:.9;font-weight:600}
h1{margin:8px 0 6px;font-size:26px;line-height:1.25;letter-spacing:.04em;font-weight:700}
.sub{margin:0;opacity:.92;max-width:72ch}
.guilloche{height:16px;border-top:1px solid #9fb3c8;border-bottom:1px solid #9fb3c8;
  background:
    repeating-linear-gradient(45deg, rgba(11,59,102,.22) 0 1px, transparent 1px 5px),
    repeating-linear-gradient(-45deg, rgba(14,116,144,.20) 0 1px, transparent 1px 5px),
    repeating-linear-gradient(90deg, rgba(11,59,102,.10) 0 1px, transparent 1px 14px);
  background-color:#f3f7fc}
.compliance{display:flex;flex-wrap:wrap;gap:8px;padding:12px 30px;background:#fff;border-bottom:1px solid var(--line)}
.tag{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border:1px solid var(--line);border-radius:4px;font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.03em;color:#334155;background:#f8fafc;font-variant-numeric:tabular-nums}
.tag-brand{border-color:var(--brand);color:var(--brand);background:#eef4fb;font-weight:700}
.tag-muted{color:var(--muted);background:#fbfdff}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;padding:18px 30px;background:#f8fbff;border-bottom:1px solid var(--line)}
.pill{background:#fff;border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.pill .l{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.pill .v{font-size:14px;font-weight:700;margin-top:2px;word-break:break-word}
.section{padding:22px 30px;border-top:1px solid var(--line)}
.section h2{margin:0 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.1em;color:#334155}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.card{border:1px solid var(--line);border-radius:12px;padding:14px;background:#fff}
.big{font-size:30px;font-weight:800;line-height:1}
.muted{color:var(--muted)}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700}
.badge.ok{color:var(--ok);background:var(--okbg);border:1px solid #bbf7d0}
.badge.warn{color:var(--warn);background:var(--warnbg);border:1px solid #fde68a}
.badge.bad{color:var(--bad);background:var(--badbg);border:1px solid #fecaca}
table{width:100%;border-collapse:collapse}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}
th{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#475569;background:#f8fafc}
pre{margin:0;white-space:pre-wrap;word-break:break-all;background:#0b1220;color:#e5edf8;padding:12px;border-radius:10px;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
ul{margin:8px 0 0 18px;padding:0}
li{margin:4px 0}
.seal{background:#f8fbff}
.kv{display:grid;grid-template-columns:220px 1fr;gap:8px 12px}
.kv .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.kv .v{font-weight:600;word-break:break-word}
.seal-grid{display:grid;grid-template-columns:minmax(0,1fr) 180px;gap:16px;align-items:start}
@media (max-width: 700px){
  .kv{grid-template-columns:1fr}
  .seal-grid{grid-template-columns:1fr}
}
.footer{padding:14px 30px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;background:#fbfdff}
@media print{
  body{background:#fff}
  .wrap{max-width:none;margin:0;padding:0}
  .doc{border:none;border-radius:0;box-shadow:none}
  .section,.hero,.meta,.footer{break-inside:avoid}
}
</style>
</head>
<body>
<div class="wrap"><div class="doc">
  <div class="hero">
    <div class="kicker">Sift 360° Diagnostics · VPMP Sealed Attestation</div>
    <h1>CRYPTOGRAPHIC SECURITY &amp; RESILIENCE ATTESTATION</h1>
    <p class="sub">Tamper-evident security and capacity assessment. The sealed payload digest below binds every reported field; verify it before relying on any number in this document.</p>
  </div>
  <div class="guilloche" aria-hidden="true"></div>

  <div class="meta">
    <div class="pill"><div class="l">Target</div><div class="v">` + html.EscapeString(target) + `</div></div>
    <div class="pill"><div class="l">Timestamp (UTC)</div><div class="v">` + html.EscapeString(ts) + `</div></div>
    <div class="pill"><div class="l">Risk level</div><div class="v"><span class="badge ` + riskClass + `">` + html.EscapeString(risk) + `</span></div></div>
    <div class="pill"><div class="l">Certificate ID</div><div class="v">` + html.EscapeString(certID) + `</div></div>
  </div>

  <div class="compliance" aria-label="Compliance mapping">
    <span class="tag tag-brand">VPMP v2 · sift.audit360/v2</span>
    <span class="tag">ISO/IEC 27001:2022 · no framework assessment attached</span>
    <span class="tag">PCI-DSS v4.0 · no framework assessment attached</span>
    <span class="tag tag-muted">Tags report mappings, not certification.</span>
  </div>

  <div class="section">
    <h2>Executive summary</h2>
    <div class="grid">
      <div class="card"><div class="muted">Resilience / overall score</div><div class="big">` + fmt.Sprintf("%d", clampDocScore(r.ResilienceScore)) + `<span style="font-size:16px;color:#64748b"> / 100</span></div><div style="margin-top:8px"><span class="badge ` + riskClass + `">` + html.EscapeString(risk) + `</span></div></div>
      <div class="card"><div class="muted">Seal status</div><div style="margin-top:6px"><span class="badge ` + sigClass + `">` + html.EscapeString(sigState) + `</span></div><div class="muted" style="margin-top:8px">Format: <b>sift.audit360/v2</b><br>Scoring: <b>` + html.EscapeString(scoringVer) + `</b></div></div>
      <div class="card"><div class="muted">Duration</div><div class="big" style="font-size:24px">` + html.EscapeString(dur) + `</div><div class="muted" style="margin-top:8px">Target-scoped diagnostic run (measured/derived evidence as reported).</div></div>
    </div>
  </div>

  <div class="section">
    <h2>Score breakdown</h2>
    ` + scoresHTML + `
  </div>

  <div class="section">
    <h2>Capacity & load evidence</h2>
    ` + capHTML + `
  </div>

  <div class="section">
    <h2>Findings</h2>
    ` + findingsHTML + `
  </div>

  <div class="section">
    <h2>Test configuration & evidence integrity</h2>
    <div class="grid">
      <div class="card">` + configHTML + `</div>
      <div class="card">
        <div class="kv">
          <div class="k">Raw evidence hash</div><div class="v"><code>` + html.EscapeString(rawHash) + `</code></div>
          <div class="k">Raw evidence format</div><div class="v">` + html.EscapeString(rawFmt) + `</div>
          <div class="k">Scoring version</div><div class="v">` + html.EscapeString(scoringVer) + `</div>
        </div>
      </div>
    </div>
  </div>

  <div class="section seal">
    <h2>Cryptographic seal (signature)</h2>
    <div class="seal-grid">
    <div>
    <div class="kv" style="margin-bottom:12px">
      <div class="k">Certificate ID</div><div class="v"><code>` + html.EscapeString(certID) + `</code></div>
      <div class="k">Seal status</div><div class="v"><span class="badge ` + sigClass + `">` + html.EscapeString(sigState) + `</span></div>
      <div class="k">Classical signature</div><div class="v"><span class="badge ` + sigClass + `">Ed25519 · ` + map[bool]string{true: "present", false: "absent"}[sig != ""] + `</span></div>
      <div class="k">Post-quantum signature</div><div class="v"><span class="badge warn">ML-DSA-65 · not present</span> <span class="muted">this build has no FIPS 204 implementation</span></div>
      <div class="k">Signed payload digest</div><div class="v"><code>` + html.EscapeString(sealDigest) + `</code> <span class="muted">(SHA-256 of the canonical sealed payload)</span></div>
      <div class="k">Quorum sign-off</div><div class="v">` + html.EscapeString(quorumText) + `</div>
      <div class="k">Signer public key (hex)</div><div class="v"><code>` + html.EscapeString(displayDash(pubKey)) + `</code></div>
    </div>
    <div class="muted" style="margin-bottom:6px">VPMP signature (hex, Ed25519 over canonical sealed payload digest):</div>
    <pre>` + html.EscapeString(displayDash(sig)) + `</pre>
    <p class="muted" style="margin:10px 0 0">This document presents the sealed audit360 report fields. Verification is performed against the canonical sealed payload (certificate ID bound to payload digest) using the signer public key and signature. The QR is a reference, not a signature.</p>
    </div>
    ` + qrBlock + `
    </div>
  </div>

  ` + renderTransparencyHTML(r) + `
  <div class="section">
    <h2>What to do next (simple)</h2>
    <div class="card">` + renderNextSteps(r) + `</div>
  </div>

  <div class="section">
    <h2>Notes & transparency</h2>
    ` + notesHTML + `
  </div>

  <div class="footer">Sift 360° Signed Audit Report · generated ` + html.EscapeString(time.Now().UTC().Format(time.RFC3339)) + ` · certificate ` + html.EscapeString(certID) + `</div>
</div></div>
</body>
</html>`
}

// RenderPDF returns a styled, professional A4 PDF document for the sealed
// audit360 report (pure Go, no external dependencies). The layout mirrors the
// HTML report: hero header, meta cards, score breakdown, capacity, findings,
// config/evidence, cryptographic seal, and notes.
func RenderPDF(r *Audit360Report) ([]byte, error) {
	d := newA360PDF()
	if r == nil {
		d.hero("CRYPTOGRAPHIC SECURITY & RESILIENCE ATTESTATION", "Sift 360° Diagnostics · VPMP Sealed Attestation", "", "")
		d.mutedCard("No report data.")
		d.footer("Sift 360° Signed Audit Report")
		return d.bytes()
	}
	pubKey := extractSignerPublicKey(r.Notes)
	certID := strings.TrimSpace(r.CertificateID)
	if certID == "" {
		certID = "unavailable"
	}
	sigPresent := strings.TrimSpace(r.VPMPSignature) != ""
	risk := displayDash(r.RiskLevel)
	sev := strings.ToLower(strings.TrimSpace(r.RiskLevel))
	riskTone := "warn"
	if strings.Contains(sev, "low") {
		riskTone = "ok"
	} else if strings.Contains(sev, "critical") || strings.Contains(sev, "high") {
		riskTone = "bad"
	}

	d.hero("CRYPTOGRAPHIC SECURITY & RESILIENCE ATTESTATION", "Sift 360° Diagnostics · VPMP Sealed Attestation", certID, risk)
	d.metaRow([][2]string{
		{"Target", displayDash(r.TargetURL)},
		{"Timestamp (UTC)", displayDash(r.Timestamp)},
		{"Risk level", risk},
		{"Certificate ID", certID},
	})

	d.section("Executive summary")
	d.summaryCards(clampDocScore(r.ResilienceScore), risk, riskTone, sigPresent, displayDash(r.ScoringVersion), r.DurationMS)

	d.section("Score breakdown")
	if r.Scores != nil {
		rows := [][]string{
			{"Overall", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.Overall))},
			{"Security", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.Security))},
			{"Resilience", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.Resilience))},
			{"Capacity", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.Capacity))},
			{"Evidence quality", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.EvidenceQuality))},
			{"Assessment coverage", fmt.Sprintf("%d / 100", clampDocScore(r.Scores.Coverage))},
		}
		d.scoreTable(rows)
	} else {
		d.mutedCard("Score breakdown unavailable in this report. Overall: " + fmt.Sprintf("%d / 100", clampDocScore(r.ResilienceScore)))
	}

	d.section("Capacity & load evidence")
	d.capacityBlock(r)

	d.section("Findings")
	if len(r.Findings) == 0 {
		d.mutedCard("No significant findings reported by the measured checks in this run.")
	} else {
		d.findingsTable(r.Findings)
	}

	d.section("Test configuration & evidence integrity")
	d.kvGrid([][2]string{
		{"Mode", displayDash(cfgStr(r.TestConfiguration, "mode"))},
		{"Requested target", displayDash(cfgStr(r.TestConfiguration, "requested"))},
		{"Max duration", cfgDur(r.TestConfiguration)},
		{"Security scan", cfgBool(r.TestConfiguration, "sec")},
		{"Active load", cfgBool(r.TestConfiguration, "load")},
		{"Authorization", cfgBool(r.TestConfiguration, "auth")},
		{"Raw evidence hash", displayDash(r.RawEvidenceHash)},
		{"Raw evidence format", displayDash(r.RawEvidenceFormat)},
		{"Scoring version", displayDash(r.ScoringVersion)},
	})

	d.section("Cryptographic seal (signature)")
	qrPayload := audit360QRPayload(r)
	qrSize := 84.0
	quorumText := "not recorded in this report"
	if ids := quorumSignoffs(r); len(ids) > 0 {
		quorumText = strings.Join(ids, ", ")
	}
	d.kvGrid([][2]string{
		{"Certificate ID", truncatePDF(certID, 52)},
		{"Seal status", map[bool]string{true: "Present (VPMP Ed25519 seal)", false: "Unavailable"}[sigPresent]},
		{"Classical signature", map[bool]string{true: "Ed25519 present", false: "Ed25519 absent"}[sigPresent]},
		{"Post-quantum signature", "ML-DSA-65 not present (no FIPS 204 in this build)"},
		{"Signed payload digest", truncatePDF(sealDigestHex(r), 52)},
		{"Quorum sign-off", truncatePDF(quorumText, 52)},
		{"Signer public key", truncatePDF(displayDash(pubKey), 52)},
	})
	// Draw QR as a reserved block below the seal grid to avoid overlap with metadata.
	d.ensure(qrSize + 34)
	qrX := d.pageW - d.margin - qrSize
	qrY := d.y - 2
	textW := qrX - d.margin - 14
	d.text(d.margin, qrY-10, 8, "F2", colInk, "QR verification reference")
	for i, line := range d.wrap("Scannable reference contains certificate/report ID and raw evidence hash. It is not a cryptographic signature.", textW, 8) {
		if i >= 3 {
			break
		}
		d.text(d.margin, qrY-24-float64(i)*10, 8, "F1", colMuted, line)
	}
	d.qrCode(qrX, qrY, qrSize, qrPayload)
	d.text(qrX, qrY-qrSize-10, 7, "F1", colMuted, "QR: ID+evidence hash")
	d.text(qrX, qrY-qrSize-19, 7, "F1", colMuted, "Reference only")
	d.y = qrY - qrSize - 28
	d.label("VPMP signature (hex, Ed25519 over canonical sealed payload digest):")
	d.monoBlock(displayDash(r.VPMPSignature))

	renderTransparencyPDF(d, r)

	d.section("What to do next (simple)")
	for _, step := range nextStepLines(r) {
		d.bullet(step)
	}

	d.section("Notes & transparency")
	if len(r.Notes) == 0 {
		d.mutedCard("No additional notes.")
	} else {
		for _, n := range r.Notes {
			n = strings.TrimSpace(n)
			if n != "" {
				d.bullet(n)
			}
		}
	}

	d.footer("Sift 360° Signed Audit Report · generated " + time.Now().UTC().Format(time.RFC3339) + " · certificate " + certID)
	return d.bytes()
}

func cfgStr(c *TestConfiguration, k string) string {
	if c == nil {
		return ""
	}
	switch k {
	case "mode":
		return c.Mode
	case "requested":
		return c.RequestedTarget
	}
	return ""
}
func cfgDur(c *TestConfiguration) string {
	if c == nil {
		return "-"
	}
	if c.MaxDurationSec <= 0 {
		return "-"
	}
	return fmt.Sprintf("%ds", c.MaxDurationSec)
}
func cfgBool(c *TestConfiguration, k string) string {
	if c == nil {
		return "-"
	}
	switch k {
	case "sec":
		return fmt.Sprintf("%t", c.SecurityScanEnabled)
	case "load":
		return fmt.Sprintf("%t", c.ActiveLoadEnabled)
	case "auth":
		return fmt.Sprintf("%t", c.AuthorizationProvided)
	}
	return "-"
}

func extractSignerPublicKey(notes []string) string {
	const pfx = "VPMP signer public key (hex): "
	for _, n := range notes {
		n = strings.TrimSpace(n)
		if strings.HasPrefix(n, pfx) {
			return strings.TrimSpace(strings.TrimPrefix(n, pfx))
		}
	}
	return ""
}

func displayDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	return s
}

func clampDocScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func renderScores(s *ScoreBreakdown, overall int) string {
	if s == nil {
		return `<div class="card"><div class="muted">Score breakdown unavailable in this report.</div><div style="margin-top:8px">Overall: <b>` + fmt.Sprintf("%d", clampDocScore(overall)) + ` / 100</b></div></div>`
	}
	row := func(name string, v int) string {
		v = clampDocScore(v)
		return fmt.Sprintf(`<tr><td>%s</td><td><b>%d</b> / 100</td><td><div style="background:#e2e8f0;border-radius:999px;height:8px;overflow:hidden"><div style="width:%d%%;height:8px;background:linear-gradient(90deg,#0e7490,#2563eb)"></div></div></td></tr>`, html.EscapeString(name), v, v)
	}
	// Coverage is always shown, including 0: it is the evidence basis for every
	// other score, and a missing row reads as "not assessed".
	coverageRow := row("Assessment coverage (evidence basis)", clampDocScore(s.Coverage))
	return `<table><thead><tr><th>Category</th><th>Score</th><th>Indicator</th></tr></thead><tbody>` +
		row("Overall", s.Overall) + row("Security", s.Security) + row("Resilience", s.Resilience) + row("Capacity", s.Capacity) + row("Evidence quality", s.EvidenceQuality) + coverageRow +
		`</tbody></table>`
}

func renderFindings(findings []Finding) string {
	if len(findings) == 0 {
		return `<div class="card muted">No significant findings reported by the measured checks in this run.</div>`
	}
	var b strings.Builder
	b.WriteString(`<table><thead><tr><th>Severity</th><th>Finding</th><th>Business impact</th><th>Remediation</th><th>Evidence</th></tr></thead><tbody>`)
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		cls := "warn"
		switch sev {
		case "critical", "high":
			cls = "bad"
		case "low", "info":
			cls = "ok"
		case "medium":
			cls = "warn"
		}
		b.WriteString(`<tr><td><span class="badge ` + cls + `">` + html.EscapeString(strings.ToUpper(displayDash(f.Severity))) + `</span></td>`)
		b.WriteString(`<td><b>` + html.EscapeString(displayDash(f.Title)) + `</b></td>`)
		b.WriteString(`<td>` + html.EscapeString(displayDash(f.ImpactSummary)) + `</td>`)
		rem := html.EscapeString(displayDash(f.Remediation))
		if u := strings.TrimSpace(f.RemediationURL); u != "" {
			rem += `<br><a class="kb-link" href="` + html.EscapeString(u) + `" target="_blank" rel="noopener noreferrer">How to fix &rarr;</a>`
		}
		b.WriteString(`<td>` + rem + `</td>`)
		b.WriteString(`<td>` + html.EscapeString(displayDash(f.Evidence)) + `</td></tr>`)
	}
	b.WriteString(`</tbody></table>`)
	return b.String()
}

func nextStepLines(r *Audit360Report) []string {
	steps := []string{}
	if r == nil {
		return []string{"No report."}
	}
	risk := strings.ToLower(strings.TrimSpace(r.RiskLevel))
	switch {
	case strings.Contains(risk, "low"):
		steps = append(steps, "Risk looks low in this scan. Keep monitoring and re-run after major changes.")
	case strings.Contains(risk, "critical") || strings.Contains(risk, "high"):
		steps = append(steps, "High/critical risk found. Fix top findings first, then re-run 360° audit.")
	default:
		steps = append(steps, "Review findings and improve weak areas before production traffic grows.")
	}
	if r.CapacitySummary != "" {
		steps = append(steps, "Capacity: "+r.CapacitySummary)
	}
	if strings.TrimSpace(r.VPMPSignature) != "" {
		steps = append(steps, "Verify this signed report in Sift /verify page or with: sift audit360 verify <report.json>.")
	}
	if len(steps) == 0 {
		steps = append(steps, "Run a full 360° audit and review findings.")
	}
	return steps
}

func renderNextSteps(r *Audit360Report) string {
	steps := []string{}
	if r == nil {
		return "<p class=\"muted\">No report.</p>"
	}
	risk := strings.ToLower(strings.TrimSpace(r.RiskLevel))
	switch {
	case strings.Contains(risk, "low"):
		steps = append(steps, "Risk looks low in this scan. Keep monitoring and re-run after major changes.")
	case strings.Contains(risk, "critical") || strings.Contains(risk, "high"):
		steps = append(steps, "High/critical risk found. Fix top findings first, then re-run 360° audit.")
	default:
		steps = append(steps, "Review findings and improve weak areas before production traffic grows.")
	}
	if r.CapacitySummary != "" {
		steps = append(steps, "Capacity: "+r.CapacitySummary)
	}
	if strings.TrimSpace(r.VPMPSignature) != "" {
		steps = append(steps, "Verify this signed report in Sift /verify page or with: sift audit360 verify <report.json>.")
	}
	if len(steps) == 0 {
		steps = append(steps, "Run a full 360° audit and review findings.")
	}
	var b strings.Builder
	b.WriteString("<ul>")
	for _, s := range steps {
		b.WriteString("<li>" + html.EscapeString(s) + "</li>")
	}
	b.WriteString("</ul>")
	return b.String()
}

func renderList(items []string) string {
	if len(items) == 0 {
		return `<div class="card muted">No additional notes.</div>`
	}
	var b strings.Builder
	b.WriteString(`<ul>`)
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		b.WriteString(`<li>` + html.EscapeString(it) + `</li>`)
	}
	b.WriteString(`</ul>`)
	return b.String()
}

func renderCapacity(r *Audit360Report) string {
	var status, detail string
	switch {
	case r.LoadTestSkipped:
		status = `<span class="badge warn">Load test skipped</span>`
		detail = "Active load/breaking-point testing was not run (e.g. Passive mode)."
	case r.CapacityBlocked:
		status = `<span class="badge warn">Capacity not measurable</span>`
		detail = fmt.Sprintf("Target refused audit traffic (HTTP %d, %.1f%% blocked). No breaking point claimed.", r.BlockedStatus, r.BlockedSharePct)
	case r.CapacityMeasurementLimited:
		status = `<span class="badge warn">Capacity not reliably measurable</span>`
		detail = "Measurement was dominated by client/network transport errors; target-attributed breach/capacity was not claimed. Re-run from a stable runner/network."
	case r.LoadTestAvailable && r.BreakingPointReached:
		status = `<span class="badge bad">Breaking point reached</span>`
		if r.BreakingPointUsers > 0 {
			detail = fmt.Sprintf("System reached failure threshold at ~%d concurrent users.", r.BreakingPointUsers)
		} else {
			detail = "Failure threshold breached during load test."
		}
	case r.LoadTestAvailable:
		status = `<span class="badge ok">No breaking point in window</span>`
		if r.MaxObservedRPS > 0 {
			detail = fmt.Sprintf("Peak observed throughput: %.2f req/s within audit window.", r.MaxObservedRPS)
		} else {
			detail = "Load test ran without breaching the failure threshold in the allotted time."
		}
	default:
		status = `<span class="badge warn">Unavailable</span>`
		detail = "Load evidence unavailable for this run (not fabricated)."
	}
	summary := strings.TrimSpace(r.CapacitySummary)
	var extra []string
	if summary != "" {
		extra = append(extra, fmt.Sprintf(`<div class="k">Plain-language summary</div><div class="v">%s</div>`, html.EscapeString(summary)))
	}
	if r.MaxSafeRPS > 0 {
		extra = append(extra, fmt.Sprintf(`<div class="k">Max safe RPS</div><div class="v">%.2f req/s</div>`, r.MaxSafeRPS))
	}
	if r.MaxObservedRPS > 0 {
		extra = append(extra, fmt.Sprintf(`<div class="k">Max observed RPS</div><div class="v">%.2f req/s</div>`, r.MaxObservedRPS))
	}
	if r.MaxObservedUsers > 0 {
		extra = append(extra, fmt.Sprintf(`<div class="k">Max observed users</div><div class="v">%d</div>`, r.MaxObservedUsers))
	}
	if r.PeakErrorRatePct > 0 {
		extra = append(extra, fmt.Sprintf(`<div class="k">Peak error rate</div><div class="v">%.2f%%</div>`, r.PeakErrorRatePct))
	}
	if r.PeakP99MS > 0 {
		extra = append(extra, fmt.Sprintf(`<div class="k">Peak p99</div><div class="v">%.0f ms</div>`, r.PeakP99MS))
	}
	if strings.TrimSpace(r.BreachReason) != "" {
		extra = append(extra, fmt.Sprintf(`<div class="k">Breach reason</div><div class="v">%s</div>`, html.EscapeString(r.BreachReason)))
	}
	extraHTML := ""
	if len(extra) > 0 {
		extraHTML = `<div class="kv" style="margin-top:12px">` + strings.Join(extra, "") + `</div>`
	}
	return `<div class="card"><div style="margin-bottom:8px">` + status + `</div><div>` + html.EscapeString(detail) + `</div>` + extraHTML + `</div>`
}

func renderConfig(c *TestConfiguration) string {
	if c == nil {
		return `<div class="muted">Test configuration not recorded.</div>`
	}
	kv := func(k, v string) string {
		return `<div class="k">` + html.EscapeString(k) + `</div><div class="v">` + html.EscapeString(v) + `</div>`
	}
	rows := []string{
		kv("Mode", displayDash(c.Mode)),
		kv("Requested target", displayDash(c.RequestedTarget)),
		kv("Max duration", fmt.Sprintf("%ds", c.MaxDurationSec)),
		kv("Security scan enabled", fmt.Sprintf("%t", c.SecurityScanEnabled)),
		kv("Active load enabled", fmt.Sprintf("%t", c.ActiveLoadEnabled)),
		kv("Authorization provided", fmt.Sprintf("%t", c.AuthorizationProvided)),
	}
	if c.LoadMaxUsers > 0 {
		rows = append(rows, kv("Load max users", fmt.Sprintf("%d", c.LoadMaxUsers)))
	}
	if c.LoadDurationSec > 0 {
		rows = append(rows, kv("Load duration", fmt.Sprintf("%ds", c.LoadDurationSec)))
	}
	if strings.TrimSpace(c.LoadProfile) != "" {
		rows = append(rows, kv("Load profile", c.LoadProfile))
	}
	return `<div class="kv">` + strings.Join(rows, "") + `</div>`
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
