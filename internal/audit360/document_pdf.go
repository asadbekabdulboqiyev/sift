package audit360

import (
	"bytes"
	"fmt"
	"html"
	"sort"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

// document_pdf.go - the styled PDF writer: a tiny pure-Go PDF builder
// and the audit report layout on top of it. The HTML and shared text
// helpers stay in document.go.

// --- styled PDF writer (pure Go, no external dependencies) ---

type rgb struct{ r, g, b float64 }

var (
	colNavy   = rgb{0.043, 0.231, 0.400}
	colTeal   = rgb{0.055, 0.455, 0.565}
	colInk    = rgb{0.059, 0.090, 0.165}
	colMuted  = rgb{0.278, 0.333, 0.412}
	colLine   = rgb{0.859, 0.890, 0.933}
	colBg     = rgb{0.957, 0.969, 0.984}
	colWhite  = rgb{1, 1, 1}
	colOk     = rgb{0.086, 0.396, 0.204}
	colOkBg   = rgb{0.925, 0.992, 0.953}
	colWarn   = rgb{0.573, 0.251, 0.055}
	colWarnBg = rgb{1, 0.984, 0.922}
	colBad    = rgb{0.600, 0.106, 0.106}
	colBadBg  = rgb{0.996, 0.949, 0.949}
)

type a360PDF struct {
	pages  []string
	cur    strings.Builder
	pageW  float64
	pageH  float64
	margin float64
	y      float64
}

func newA360PDF() *a360PDF {
	d := &a360PDF{pageW: 595.28, pageH: 841.89, margin: 40, y: 0}
	d.newPage()
	return d
}

func (d *a360PDF) newPage() {
	if d.cur.Len() > 0 {
		d.pages = append(d.pages, d.cur.String())
		d.cur.Reset()
	}
	d.y = d.pageH - 40
	// Institutional double-line frame. The hero band is drawn over its top,
	// the way a certificate header bleeds over the border.
	d.strokeRect(20, 20, d.pageW-40, d.pageH-40, colNavy, 1.0)
	d.strokeRect(24, 24, d.pageW-48, d.pageH-48, colTeal, 0.35)
}

func (d *a360PDF) ensure(h float64) {
	if d.y-h < 45 {
		d.newPage()
	}
}

func (d *a360PDF) setFill(c rgb)   { fmt.Fprintf(&d.cur, "%.3f %.3f %.3f rg\n", c.r, c.g, c.b) }
func (d *a360PDF) setStroke(c rgb) { fmt.Fprintf(&d.cur, "%.3f %.3f %.3f RG\n", c.r, c.g, c.b) }
func (d *a360PDF) rect(x, y, w, h float64, fill rgb) {
	d.setFill(fill)
	fmt.Fprintf(&d.cur, "%.2f %.2f %.2f %.2f re f\n", x, y, w, h)
}
func (d *a360PDF) strokeRect(x, y, w, h float64, stroke rgb, lw float64) {
	d.setStroke(stroke)
	fmt.Fprintf(&d.cur, "%.2f w %.2f %.2f %.2f %.2f re S\n", lw, x, y, w, h)
}
func (d *a360PDF) line(x1, y1, x2, y2 float64, stroke rgb, lw float64) {
	d.setStroke(stroke)
	fmt.Fprintf(&d.cur, "%.2f w %.2f %.2f m %.2f %.2f l S\n", lw, x1, y1, x2, y2)
}

func (d *a360PDF) text(x, y, size float64, font string, c rgb, s string) {
	s = sanitizePDFText(s)
	d.setFill(c)
	fmt.Fprintf(&d.cur, "BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", font, size, x, y, pdfEscapeStr(s))
}

func (d *a360PDF) wrap(s string, fontSize, maxW float64) []string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return []string{""}
	}
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		try := w
		if cur != "" {
			try = cur + " " + w
		}
		if approxWidth(try, fontSize) <= maxW || cur == "" {
			cur = try
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func approxWidth(s string, fontSize float64) float64 {
	return float64(len([]rune(s))) * fontSize * 0.52
}

func (d *a360PDF) hero(title, kicker, certID, risk string) {
	// top hero bar - spaced to avoid text overlap
	d.rect(0, d.pageH-148, d.pageW, 148, colNavy)
	d.rect(0, d.pageH-148, d.pageW, 6, colTeal)
	d.text(d.margin, d.pageH-30, 8.5, "F2", rgb{0.75, 0.86, 0.93}, kicker)
	// Main title on its own line, wrapped if needed.
	titleLines := d.wrap(title, 20, d.pageW-2*d.margin-230)
	for i, ln := range titleLines {
		if i > 1 {
			break
		}
		d.text(d.margin, d.pageH-60-float64(i)*34, 20, "F2", colWhite, ln)
	}
	d.text(d.margin, d.pageH-132, 9.5, "F1", rgb{0.82, 0.89, 0.95}, "Professional security and capacity diagnostics with cryptographic seal metadata")
	if certID != "" {
		boxX := d.pageW - d.margin - 210
		d.rect(boxX, d.pageH-86, 210, 34, rgb{0.07, 0.30, 0.48})
		d.strokeRect(boxX, d.pageH-86, 210, 34, rgb{0.20, 0.45, 0.62}, 0.4)
		d.text(boxX+8, d.pageH-64, 7.5, "F1", rgb{0.75, 0.86, 0.93}, "CERTIFICATE ID")
		d.text(boxX+8, d.pageH-78, 9.5, "F2", colWhite, truncatePDF(certID, 30))
	}
	d.y = d.pageH - 160
}

func (d *a360PDF) metaRow(items [][2]string) {
	d.ensure(46)
	w := (d.pageW - 2*d.margin - float64(len(items)-1)*8) / float64(len(items))
	y := d.y
	for i, it := range items {
		x := d.margin + float64(i)*(w+8)
		d.rect(x, y-34, w, 34, colBg)
		d.strokeRect(x, y-34, w, 34, colLine, 0.5)
		d.text(x+8, y-13, 7.5, "F1", colMuted, strings.ToUpper(it[0]))
		d.text(x+8, y-25, 9.5, "F2", colInk, truncatePDF(it[1], 60))
	}
	d.y -= 46
}

func (d *a360PDF) section(title string) {
	d.ensure(28)
	d.y -= 6
	d.text(d.margin, d.y, 10.5, "F2", colNavy, strings.ToUpper(title))
	d.y -= 4
	d.line(d.margin, d.y, d.pageW-d.margin, d.y, colLine, 0.8)
	d.y -= 12
}

func (d *a360PDF) summaryCards(score int, risk, riskTone string, sig bool, scoring string, durMS int64) {
	d.ensure(104)
	gap := 10.0
	w := (d.pageW - 2*d.margin - 2*gap) / 3
	y := d.y
	cards := []struct{ label, val, sub string }{
		{"RESILIENCE / OVERALL", fmt.Sprintf("%d / 100", score), "Risk: " + risk},
		{"SEAL STATUS", map[bool]string{true: "SIGNED", false: "UNAVAILABLE"}[sig], "Format: sift.audit360/v2"},
		{"DURATION", fmt.Sprintf("%d ms", durMS), "Scoring: " + scoring},
	}
	for i, c := range cards {
		x := d.margin + float64(i)*(w+gap)
		d.rect(x, y-94, w, 94, colWhite)
		d.strokeRect(x, y-94, w, 94, colLine, 0.6)
		d.text(x+10, y-12, 7.5, "F1", colMuted, c.label)
		// Lowered value baseline to avoid overlap with label on some renderers.
		d.text(x+10, y-60, 20, "F2", colInk, truncatePDF(c.val, 14))
		subCol := colMuted
		if i == 0 {
			subCol = toneColor(riskTone)
		}
		if i == 1 {
			if sig {
				subCol = colOk
			} else {
				subCol = colWarn
			}
		}
		d.text(x+10, y-84, 9, "F1", subCol, truncatePDF(c.sub, 24))
	}
	d.y -= 106
}

func toneColor(t string) rgb {
	switch t {
	case "ok":
		return colOk
	case "bad":
		return colBad
	default:
		return colWarn
	}
}

func (d *a360PDF) scoreTable(rows [][]string) {
	d.ensure(float64(len(rows))*20 + 24)
	x := d.margin
	w := d.pageW - 2*d.margin
	y := d.y
	d.rect(x, y-20, w, 20, colBg)
	d.text(x+8, y-13, 8, "F2", colMuted, "CATEGORY")
	d.text(x+w-120, y-13, 8, "F2", colMuted, "SCORE")
	y -= 20
	for i, r := range rows {
		if i%2 == 0 {
			d.rect(x, y-20, w, 20, rgb{0.985, 0.99, 0.995})
		}
		d.line(x, y-20, x+w, y-20, colLine, 0.4)
		d.text(x+8, y-13, 9.5, "F1", colInk, r[0])
		d.text(x+w-120, y-13, 9.5, "F2", colInk, r[1])
		// bar
		score := 0
		_, _ = fmt.Sscanf(r[1], "%d", &score)
		barW := 90.0
		barX := x + w - 100
		d.rect(barX, y-14, barW, 6, rgb{0.886, 0.91, 0.941})
		fill := barW * float64(clampDocScore(score)) / 100.0
		d.rect(barX, y-14, fill, 6, colTeal)
		y -= 20
	}
	d.y = y - 8
}

func (d *a360PDF) capacityBlock(r *Audit360Report) {
	d.ensure(70)
	status, detail, tone := "Unavailable", "Load evidence unavailable for this run (not fabricated).", "warn"
	switch {
	case r.LoadTestSkipped:
		status, detail, tone = "Load test skipped", "Active load/breaking-point testing was not run (e.g. Passive mode).", "warn"
	case r.CapacityBlocked:
		status, detail, tone = "Capacity not measurable", fmt.Sprintf("Target refused audit traffic (HTTP %d, %.1f%% blocked). No breaking point claimed.", r.BlockedStatus, r.BlockedSharePct), "warn"
	case r.CapacityMeasurementLimited:
		status, detail, tone = "Capacity not reliably measurable", "Measurement was dominated by client/network transport errors; target-attributed breach/capacity was not claimed. Re-run from a stable runner/network.", "warn"
	case r.LoadTestAvailable && r.BreakingPointReached:
		status = "Breaking point reached"
		if r.BreakingPointUsers > 0 {
			detail = fmt.Sprintf("System reached failure threshold at ~%d concurrent users.", r.BreakingPointUsers)
		} else {
			detail = "Failure threshold breached during load test."
		}
		tone = "bad"
	case r.LoadTestAvailable:
		status = "No breaking point in window"
		if r.MaxObservedRPS > 0 {
			detail = fmt.Sprintf("Peak observed throughput: %.2f req/s within audit window.", r.MaxObservedRPS)
		} else {
			detail = "Load test ran without breaching the failure threshold in the allotted time."
		}
		tone = "ok"
	}
	summary := strings.TrimSpace(r.CapacitySummary)
	summaryLines := []string{}
	if summary != "" {
		summaryLines = d.wrap("Summary: "+summary, 9.0, d.pageW-2*d.margin-24)
	}
	detailLines := d.wrap(detail, 9.5, d.pageW-2*d.margin-24)
	extraCount := 0
	if r.MaxSafeRPS > 0 {
		extraCount++
	}
	if r.MaxObservedRPS > 0 {
		extraCount++
	}
	if r.MaxObservedUsers > 0 {
		extraCount++
	}
	boxH := 30.0 + float64(len(summaryLines))*11 + float64(len(detailLines))*12 + 10
	if len(summaryLines) > 0 {
		boxH += 4
	}
	if extraCount > 0 {
		boxH += 16
	}
	if boxH < 58 {
		boxH = 58
	}
	d.ensure(boxH + 10)
	d.rect(d.margin, d.y-boxH, d.pageW-2*d.margin, boxH, colWhite)
	d.strokeRect(d.margin, d.y-boxH, d.pageW-2*d.margin, boxH, colLine, 0.6)
	d.badge(d.margin+10, d.y-18, status, tone)
	textY := d.y - 36
	for i, ln := range summaryLines {
		d.text(d.margin+10, textY-float64(i)*11, 9.0, "F2", colInk, ln)
	}
	textY2 := textY - float64(len(summaryLines))*11
	if len(summaryLines) > 0 {
		textY2 -= 2
	}
	for i, ln := range detailLines {
		d.text(d.margin+10, textY2-float64(i)*12, 9.2, "F1", colMuted, ln)
	}
	if extraCount > 0 {
		extraY := d.y - boxH + 14
		extraX := d.margin + 10
		if r.MaxSafeRPS > 0 {
			d.text(extraX, extraY, 8.5, "F1", colMuted, fmt.Sprintf("Max safe RPS: %.2f", r.MaxSafeRPS))
			extraX += 150
		}
		if r.MaxObservedRPS > 0 {
			d.text(extraX, extraY, 8.5, "F1", colMuted, fmt.Sprintf("Max observed RPS: %.2f", r.MaxObservedRPS))
			extraX += 170
		}
		if r.MaxObservedUsers > 0 {
			d.text(extraX, extraY, 8.5, "F1", colMuted, fmt.Sprintf("Max observed users: %d", r.MaxObservedUsers))
		}
	}
	d.y -= boxH + 10
}

func (d *a360PDF) badge(x, y float64, text, tone string) {
	bg, fg := colWarnBg, colWarn
	switch tone {
	case "ok":
		bg, fg = colOkBg, colOk
	case "bad":
		bg, fg = colBadBg, colBad
	}
	w := approxWidth(text, 8) + 14
	d.rect(x, y-10, w, 14, bg)
	d.strokeRect(x, y-10, w, 14, fg, 0.3)
	d.text(x+7, y-7, 8, "F2", fg, text)
}

func (d *a360PDF) qrCode(x, y, size float64, payload string) {
	if strings.TrimSpace(payload) == "" {
		return
	}
	mod, err := sealqr.Encode(payload, sealqr.ECM)
	if err != nil || len(mod) == 0 {
		return
	}
	n := len(mod)
	cell := size / float64(n)
	d.rect(x, y-size, size, size, colWhite)
	d.strokeRect(x, y-size, size, size, colLine, 0.4)
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if mod[r][c] {
				px := x + float64(c)*cell
				py := y - float64(r)*cell - cell
				d.rect(px, py, cell+0.2, cell+0.2, colInk)
			}
		}
	}
}

func (d *a360PDF) findingsTable(findings []Finding) {
	colW := []float64{60, 140, 150, 160}
	headers := []string{"SEVERITY", "FINDING", "IMPACT", "REMEDIATION"}
	d.ensure(24)
	x := d.margin
	y := d.y
	wTotal := d.pageW - 2*d.margin
	d.rect(x, y-18, wTotal, 18, colBg)
	cx := x + 6
	for i, h := range headers {
		d.text(cx, y-12, 7.5, "F2", colMuted, h)
		cx += colW[i]
	}
	y -= 18
	for _, f := range findings {
		var rowH float64
		lines := d.wrap(displayDash(f.Title), 8.5, colW[1]-10)
		linesI := d.wrap(displayDash(f.ImpactSummary), 8.5, colW[2]-10)
		linesR := d.wrap(displayDash(f.Remediation), 8.5, colW[3]-10)
		if u := strings.TrimSpace(f.RemediationURL); u != "" {
			linesR = append(linesR, d.wrap("Fix guide: "+u, 8, colW[3]-10)...)
		}
		maxL := len(lines)
		if len(linesI) > maxL {
			maxL = len(linesI)
		}
		if len(linesR) > maxL {
			maxL = len(linesR)
		}
		if maxL < 1 {
			maxL = 1
		}
		rowH = float64(maxL)*10 + 12
		if y-rowH < 45 {
			d.newPage()
			y = d.y
			d.rect(x, y-18, wTotal, 18, colBg)
			cx = x + 6
			for i, h := range headers {
				d.text(cx, y-12, 7.5, "F2", colMuted, h)
				cx += colW[i]
			}
			y -= 18
		}
		d.strokeRect(x, y-rowH, wTotal, rowH, colLine, 0.3)
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		tone := "warn"
		switch sev {
		case "critical", "high":
			tone = "bad"
		case "low", "info":
			tone = "ok"
		}
		d.badge(x+6, y-13, strings.ToUpper(displayDash(f.Severity)), tone)
		cx = x + 6
		drawLines := func(ls []string, off int) {
			xx := cx + float64(off)
			for j, ln := range ls {
				if j > 4 {
					break
				}
				d.text(xx, y-13-float64(j)*10, 8.5, "F1", colInk, ln)
			}
		}
		_ = cx
		drawLines(lines, int(colW[0]))
		drawLines(linesI, int(colW[0]+colW[1]))
		drawLines(linesR, int(colW[0]+colW[1]+colW[2]))
		y -= rowH
	}
	d.y = y - 8
}

func (d *a360PDF) kvGrid(items [][2]string) {
	rowH := 18.0
	h := float64(len(items))*rowH + 10
	d.ensure(h)
	x := d.margin
	y := d.y
	d.rect(x, y-h, d.pageW-2*d.margin, h, colWhite)
	d.strokeRect(x, y-h, d.pageW-2*d.margin, h, colLine, 0.5)
	yy := y - 14
	for _, it := range items {
		d.text(x+10, yy, 8, "F1", colMuted, strings.ToUpper(it[0]))
		d.text(x+210, yy, 9, "F2", colInk, truncatePDF(it[1], 60))
		yy -= rowH
	}
	d.y = y - h - 10
}

func (d *a360PDF) label(s string) {
	d.ensure(14)
	d.text(d.margin, d.y, 8.5, "F1", colMuted, s)
	d.y -= 14
}
func (d *a360PDF) monoBlock(s string) {
	lines := chunkString(strings.TrimSpace(s), 92)
	h := float64(len(lines))*11 + 16
	if h < 34 {
		h = 34
	}
	d.ensure(h)
	d.rect(d.margin, d.y-h, d.pageW-2*d.margin, h, rgb{0.043, 0.071, 0.125})
	yy := d.y - 14
	for _, ln := range lines {
		d.text(d.margin+10, yy, 8, "F1", rgb{0.898, 0.929, 0.973}, ln)
		yy -= 11
	}
	d.y -= h + 10
}
func (d *a360PDF) mutedCard(s string) {
	d.ensure(30)
	d.rect(d.margin, d.y-26, d.pageW-2*d.margin, 26, colBg)
	d.strokeRect(d.margin, d.y-26, d.pageW-2*d.margin, 26, colLine, 0.5)
	d.text(d.margin+10, d.y-16, 9, "F1", colMuted, truncatePDF(s, 110))
	d.y -= 36
}
func (d *a360PDF) bullet(s string) {
	d.ensure(14)
	for i, ln := range d.wrap(s, 9, d.pageW-2*d.margin-20) {
		prefix := "  "
		if i == 0 {
			prefix = "- "
		}
		d.text(d.margin+8, d.y, 9, "F1", colInk, prefix+ln)
		d.y -= 12
	}
}

func (d *a360PDF) footer(text string) {
	for i := range d.pages {
		// footers are added at bytes() time; we store text in footer field? simpler: draw on last page only
		_ = i
	}
	d.ensure(20)
	d.line(d.margin, 34, d.pageW-d.margin, 34, colLine, 0.5)
	d.text(d.margin, 24, 7.5, "F1", colMuted, truncatePDF(text, 120))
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

func (d *a360PDF) bytes() ([]byte, error) {
	if d.cur.Len() > 0 {
		d.pages = append(d.pages, d.cur.String())
	}
	if len(d.pages) == 0 {
		d.pages = []string{""}
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	type obj struct{ id, off int }
	var objs []obj
	add := func(id int, body string) {
		objs = append(objs, obj{id, b.Len()})
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	fontRegular := 3 + len(d.pages)*2
	fontBold := fontRegular + 1
	kids := make([]string, 0, len(d.pages))
	for i := range d.pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 3+i*2))
	}
	add(1, "<< /Type /Catalog /Pages 2 0 R >>")
	add(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(d.pages)))
	for i, content := range d.pages {
		pid := 3 + i*2
		cid := 4 + i*2
		stream := content
		add(pid, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>", d.pageW, d.pageH, fontRegular, fontBold, cid))
		add(cid, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream))
	}
	add(fontRegular, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	add(fontBold, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	sort.Slice(objs, func(i, j int) bool { return objs[i].id < objs[j].id })
	maxID := fontBold
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", maxID+1)
	off := map[int]int{}
	for _, o := range objs {
		off[o.id] = o.off
	}
	for id := 1; id <= maxID; id++ {
		if o, ok := off[id]; ok {
			fmt.Fprintf(&b, "%010d 00000 n \n", o)
		} else {
			b.WriteString("0000000000 00000 f \n")
		}
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", maxID+1, xref)
	return b.Bytes(), nil
}

// Keep for existing tests.
func pdfEscapeStr(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '(', ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			switch {
			case r >= 32 && r <= 126:
				b.WriteRune(r)
			case r == '\n' || r == '\r' || r == '\t':
				b.WriteByte(' ')
			default:
				b.WriteRune('?')
			}
		}
	}
	return b.String()
}

func sanitizePDFText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 32 && r != '\n' {
			return -1
		}
		return r
	}, s)
}

// renderTransparencyHTML prints the embedded transparency proof, if any.
func renderTransparencyHTML(r *Audit360Report) string {
	b := r.Transparency
	if b == nil {
		return ""
	}
	witness := "not cosigned"
	if b.Witness != nil {
		witness = "cosigned by " + truncateHex(b.Witness.WitnessKey, 16) + "…"
	}
	return `<div class="section seal">
    <h2>Transparency log proof</h2>
    <div class="kv">
      <div class="k">Leaf index</div><div class="v"><code>` + html.EscapeString(strconv.FormatInt(b.LeafIndex, 10)) + `</code></div>
      <div class="k">Tree size</div><div class="v"><code>` + html.EscapeString(strconv.FormatInt(b.TreeHead.TreeSize, 10)) + `</code></div>
      <div class="k">Merkle root (SHA-256)</div><div class="v"><code>` + html.EscapeString(b.TreeHead.RootHash) + `</code></div>
      <div class="k">Log public key</div><div class="v"><code>` + html.EscapeString(b.TreeHead.PublicKey) + `</code></div>
      <div class="k">Witness</div><div class="v">` + html.EscapeString(witness) + `</div>
      <div class="k">Issuer key</div><div class="v"><code>` + html.EscapeString(displayDash(extractSignerPublicKey(r.Notes))) + `</code></div>
      <div class="k">Revocation</div><div class="v">` + audit360RevocationHTML(r) + `</div>
    </div>
    <p class="muted" style="margin:10px 0 0">This proof is embedded in the report and verifies offline against the signed tree head: <code>sift audit360 verify report.json</code>. No access to the log is needed.</p>
  </div>

  `
}

// renderTransparencyPDF prints the same proof in the PDF.
func renderTransparencyPDF(d *a360PDF, r *Audit360Report) {
	b := r.Transparency
	if b == nil {
		return
	}
	witness := "not cosigned"
	if b.Witness != nil {
		witness = "cosigned (" + truncatePDF(b.Witness.WitnessKey, 40) + ")"
	}
	d.section("Transparency log proof")
	rev := "active (no revocation statement)"
	if r.Revocation != nil {
		rev = "REVOKED at " + r.Revocation.Statement.RevokedAt
		if r.Revocation.Statement.Reason != "" {
			rev += " (" + r.Revocation.Statement.Reason + ")"
		}
	}
	d.kvGrid([][2]string{
		{"Leaf index", strconv.FormatInt(b.LeafIndex, 10)},
		{"Tree size", strconv.FormatInt(b.TreeHead.TreeSize, 10)},
		{"Merkle root", truncatePDF(b.TreeHead.RootHash, 52)},
		{"Log public key", truncatePDF(b.TreeHead.PublicKey, 52)},
		{"Witness", witness},
		{"Issuer key", truncatePDF(extractSignerPublicKey(r.Notes), 52)},
		{"Revocation", rev},
	})
	d.label("The inclusion proof is embedded in the JSON report; verify offline with: sift audit360 verify report.json")
}

// audit360RevocationHTML states whether the report has been revoked.
func audit360RevocationHTML(r *Audit360Report) string {
	if r.Revocation == nil {
		return `<span class="badge ok">active</span> no revocation statement`
	}
	reason := r.Revocation.Statement.Reason
	if reason == "" {
		reason = "no reason given"
	}
	return `<span class="badge bad">REVOKED</span> at ` + html.EscapeString(displayDash(r.Revocation.Statement.RevokedAt)) + ` (` + html.EscapeString(reason) + `)`
}

func truncateHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
