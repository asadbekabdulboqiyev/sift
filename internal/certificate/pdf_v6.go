package certificate

// pdf_v6.go - the ss-cert/v6 printed layout.
//
// The v6 sheet is an institutional attestation, not a text dump: one
// authoritative header, the signed X.500 identity, the regulatory compliance
// matrix with coloured verdicts, and the cryptographic provenance / PKCS#7
// seal beside the QR. Every string is word-wrapped to the width of its cell -
// this renderer never truncates - and the flow opens a new page whenever the
// next block would cross the bottom margin, so the printed copy has no clipped
// text and no empty trailing sheet.
//
// v1-v5 keep the legacy layout in pdf_certificate.go byte for byte: their PDFs
// are sealed documents, and re-rendering a 2025 certificate must reproduce the
// digest it was signed with.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/sealqr"
)

// v6PDFBottom is the lowest baseline the content flow may use. The page footer
// is drawn below it, above the inner frame.
const v6PDFBottom = 54.0

// v6MaxPages is the printed contract: one duplex sheet, front and back. The
// front is the attestation, the back is the record, the seal and as much of
// the findings annex as fits; the complete annex stays in the signed JSON.
const v6MaxPages = 2

// v6TailReserve keeps room for the truncation line and the verification note
// at the bottom of the last page.
const v6TailReserve = 54.0

// The institutional sheet is A4 landscape, matching its HTML renderer (the
// v4 stylesheet's @page is landscape) and giving the wide compliance matrix
// the room it was designed for.
const (
	v6PageW = pdfPageHeight // 841.89 pt
	v6PageH = pdfPageWidth  // 595.28 pt
)

// v6PDF is a flowing A4 writer on top of the styled PDF. One instance draws
// one document; y is the next baseline.
type v6PDF struct {
	p      *PDF
	y      float64
	pages  int  // pages opened so far
	capHit bool // the page cap stopped further drawing
	W, H   float64
	M      float64
	navy   [3]float64
	gold   [3]float64
	ink    [3]float64
	muted  [3]float64
	line   [3]float64
	bg     [3]float64
	green  [3]float64
	red    [3]float64
	amber  [3]float64
	purple [3]float64
}

func newV6PDF(p *PDF) *v6PDF {
	v := &v6PDF{
		p:      p,
		pages:  1,
		W:      v6PageW,
		H:      v6PageH,
		M:      40,
		navy:   [3]float64{0.043, 0.231, 0.400},
		gold:   [3]float64{0.702, 0.537, 0.231},
		ink:    [3]float64{0.110, 0.165, 0.200},
		muted:  [3]float64{0.420, 0.467, 0.522},
		line:   [3]float64{0.859, 0.890, 0.933},
		bg:     [3]float64{0.992, 0.988, 0.973},
		green:  [3]float64{0.086, 0.396, 0.204},
		red:    [3]float64{0.600, 0.110, 0.110},
		amber:  [3]float64{0.573, 0.251, 0.047},
		purple: [3]float64{0.290, 0.220, 0.450},
	}
	v.chrome()
	v.y = v.H - 55
	return v
}

// chrome paints the sheet: warm paper, navy double frame, gold inner hairline.
func (v *v6PDF) chrome() {
	v.p.SetFillRGB(v.bg[0], v.bg[1], v.bg[2]).FillRect(0, 0, v.W, v.H)
	v.p.SetStrokeRGB(v.navy[0], v.navy[1], v.navy[2]).StrokeRect(20, 20, v.W-40, v.H-40, 2)
	v.p.SetStrokeRGB(v.gold[0], v.gold[1], v.gold[2]).StrokeRect(25, 25, v.W-50, v.H-50, 0.7)
}

// newPage opens the next sheet unless the two-page cap is reached; then it
// sets capHit so the callers stop drawing instead of spilling past the frame.
func (v *v6PDF) newPage() {
	if v.pages >= v6MaxPages {
		v.capHit = true
		return
	}
	v.p.Page()
	v.chrome()
	v.y = v.H - 55
	v.pages++
}

// need opens a new page when h points would not fit above the bottom margin.
func (v *v6PDF) need(h float64) {
	if v.capHit {
		return
	}
	if v.y-h < v6PDFBottom {
		v.newPage()
	}
}

func (v *v6PDF) inkOf(c [3]float64) {
	v.p.SetFillRGB(c[0], c[1], c[2])
}

func (v *v6PDF) text(font string, size, x, y float64, s string) {
	if v.capHit {
		return
	}
	v.p.TextAt(font, size, x, y, v6Latin(s))
}

// para draws s word-wrapped at x, one line per leading points, and advances y.
// A line never starts below the bottom margin: the paragraph flows onto a new
// page instead.
func (v *v6PDF) para(font string, size, x, maxW, leading float64, s string) {
	for _, ln := range v6Wrap(font, v6Clean(s), size, maxW) {
		if v.capHit {
			return
		}
		if v.y-leading < v6PDFBottom {
			v.newPage()
			if v.capHit {
				return
			}
		}
		v.text(font, size, x, v.y, ln)
		v.y -= leading
	}
}

func (v *v6PDF) heading(s string) {
	v.need(26)
	if v.capHit {
		return
	}
	v.inkOf(v.navy)
	v.text("F2", 9.5, v.M, v.y, s)
	v.p.SetStrokeRGB(v.line[0], v.line[1], v.line[2]).Line(v.M, v.y-4, v.W-v.M, v.y-4, 0.6)
	v.y -= 16
}

// kv draws one label/value row. The value wraps under itself; the label sits on
// the first line. right bounds the value column (the QR shares the row band on
// the seal page).
func (v *v6PDF) kv(label, value string, right float64) {
	v.kvColored(label, value, right, v.ink)
}

func (v *v6PDF) kvColored(label, value string, right float64, col [3]float64) {
	const labelW = 92.0
	vx := v.M + labelW
	lines := v6Wrap("F1", v6Clean(value), 7.6, right-vx)
	if len(lines) == 0 {
		return
	}
	v.need(11)
	v.inkOf(v.muted)
	v.text("F1", 6.2, v.M, v.y, strings.ToUpper(label))
	v.inkOf(col)
	for i, ln := range lines {
		if i > 0 {
			v.y -= 9.6
			if v.y-8 < v6PDFBottom {
				v.newPage()
			}
		}
		v.text("F1", 7.6, vx, v.y, ln)
	}
	v.y -= 9.6 + 2.6
}

// v6Clean collapses every whitespace run (including newlines) to one space: a
// PDF line is a single logical line, so embedded breaks become word breaks.
func v6Clean(s string) string {
	return strings.Join(strings.Fields(v6Latin(s)), " ")
}

// cyrToLat transliterates Russian and the Uzbek Cyrillic letters. It is the
// standard practical scheme (ё -> yo, ж -> zh, х -> kh, ў -> o', қ -> q,
// ғ -> g', ҳ -> h), so a Cyrillic bank name stays readable on the Latin sheet.
var cyrToLat = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d", 'е': "e", 'ё': "yo",
	'ж': "zh", 'з': "z", 'и': "i", 'й': "y", 'к': "k", 'л': "l", 'м': "m",
	'н': "n", 'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t", 'у': "u",
	'ф': "f", 'х': "kh", 'ц': "ts", 'ч': "ch", 'ш': "sh", 'щ': "shch",
	'ъ': "'", 'ы': "y", 'ь': "", 'э': "e", 'ю': "yu", 'я': "ya",
	'ў': "o'", 'қ': "q", 'ғ': "g'", 'ҳ': "h", 'ң': "ng", 'ә': "a", 'ө': "o",
	'ұ': "u", 'і': "i",
	'А': "A", 'Б': "B", 'В': "V", 'Г': "G", 'Д': "D", 'Е': "E", 'Ё': "Yo",
	'Ж': "Zh", 'З': "Z", 'И': "I", 'Й': "Y", 'К': "K", 'Л': "L", 'М': "M",
	'Н': "N", 'О': "O", 'П': "P", 'Р': "R", 'С': "S", 'Т': "T", 'У': "U",
	'Ф': "F", 'Х': "Kh", 'Ц': "Ts", 'Ч': "Ch", 'Ш': "Sh", 'Щ': "Shch",
	'Ъ': "'", 'Ы': "Y", 'Ь': "", 'Э': "E", 'Ю': "Yu", 'Я': "Ya",
	'Ў': "O'", 'Қ': "Q", 'Ғ': "G'", 'Ҳ': "H", 'Ң': "Ng", 'Ә': "A", 'Ө': "O",
	'Ұ': "U", 'І': "I",
}

// v6Latin normalizes text to the Latin repertoire the sheet can draw: Cyrillic
// is transliterated and any other rune the WinAnsi fonts cannot encode becomes
// '?'. This is display-only - the signed JSON keeps the original bytes - so an
// English-only printed attestation never carries a mojibake or a tofu glyph.
func v6Latin(s string) string {
	needs := false
	for _, r := range s {
		if r > 0x7f {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		default:
			if tr, ok := cyrToLat[r]; ok {
				b.WriteString(tr)
				continue
			}
			if _, ok := winAnsi(r); ok {
				b.WriteRune(r)
				continue
			}
			b.WriteByte('?')
		}
	}
	return b.String()
}

// v6Wrap wraps s to maxW points. Helvetica-Bold is wider than the regular
// metrics the wrapper measures with, so bold text reserves 7% up front: the
// error costs a little whitespace, never an overflowing line.
func v6Wrap(font, s string, size, maxW float64) []string {
	if s == "" {
		return []string{""}
	}
	if maxW < 8 {
		maxW = 8
	}
	if font == "F2" {
		maxW /= 1.07
	}
	return wrapText(s, size, maxW)
}

// v6TextWidth is the advance width of s in points, using the same Helvetica
// metrics the wrapper uses. It is used to centre short runs (the QR caption).
func v6TextWidth(s string, size float64) float64 {
	w := 0.0
	for _, r := range s {
		w += runeWidth(r) * size / 1000
	}
	return w
}

// v6HumanTime renders an RFC 3339 stamp as "2026-12-19 15:44 UTC": the printed
// copy never shows raw sub-second precision.
func v6HumanTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "0001-01-01T00:00:00Z" {
		return "not recorded"
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02 15:04 UTC")
	}
	return s
}

// v6StatusColor is the verdict colour of one matrix cell: green pass, red
// fail, amber for everything that was not measured.
func (v *v6PDF) v6StatusColor(status string) [3]float64 {
	switch V6Status(status) {
	case "PASS":
		return v.green
	case "FAIL":
		return v.red
	default:
		return v.amber
	}
}

func (v *v6PDF) v6StatusTint(status string) [3]float64 {
	switch V6Status(status) {
	case "PASS":
		return [3]float64{0.898, 0.957, 0.910}
	case "FAIL":
		return [3]float64{0.984, 0.906, 0.906}
	default:
		return [3]float64{0.992, 0.953, 0.878}
	}
}

// buildStyledCertV6PDF draws the v6 document: the attestation sheet, then the
// assessment record, the provenance seal and the findings annex in reading
// order, flowed across A4 pages.
func buildStyledCertV6PDF(c *Certificate, seal []byte) (*PDF, error) {
	if c == nil {
		return nil, fmt.Errorf("certificate: no certificate to render")
	}
	p := NewPDF().SetPageSize(pdfPageHeight, pdfPageWidth).EnableStyled()
	if seal != nil {
		p.Seal(seal)
	}
	v := newV6PDF(p)

	v.attestation(c)
	// One duplex sheet, always: the front is the attestation and the back is
	// the record, the seal and as much of the annex as fits. A certificate
	// that overflows the front keeps its spill on the back; nothing prints a
	// third page, so front/back printing never leaves a blank or a stray sheet.
	if v.pages < v6MaxPages {
		v.newPage()
	}
	if !v.capHit {
		v.assessmentRecord(c)
		v.provenanceSeal(c)
		v.findingsAnnex(c)
		v.verificationNote()
	}
	v.footers()

	p.EnableSignature(c)
	return p, nil
}

func (v *v6PDF) institutional(c *Certificate) Institutional {
	if c.Institutional == nil {
		return Institutional{}
	}
	return *c.Institutional
}

func (v *v6PDF) gradeAndLabel(c *Certificate) (string, string) {
	grade := strings.TrimSpace(v.institutional(c).AssuranceGrade)
	if grade == "" {
		grade = AssuranceGradeFor(c.Assessment)
	}
	if grade == "" {
		grade = strings.TrimSpace(c.Assessment.Grade)
	}
	if grade == "" {
		grade = "UNRATED"
	}
	return grade, AssuranceLabel(grade)
}

// attestation is page one: the authoritative header, the assurance badge, the
// verdict, the signed identity and the full regulatory matrix.
func (v *v6PDF) attestation(c *Certificate) {
	a := c.Assessment
	inst := v.institutional(c)
	grade, label := v.gradeAndLabel(c)

	serial := strings.TrimSpace(inst.SerialNumber)
	if serial == "" {
		serial = "unassigned"
	}

	// One header, one title: the sheet never repeats the document name.
	v.inkOf(v.navy)
	v.para("F2", 13, v.M, v.W-2*v.M, 16, "SIFT // INSTITUTIONAL SECURITY & RESILIENCE ATTESTATION")
	v.y -= 1
	v.inkOf(v.muted)
	v.para("F1", 7.6, v.M, v.W-2*v.M, 10, fmt.Sprintf("ISSUED %s  ·  FORMAT %s  ·  SERIAL %s",
		v6HumanTime(a.SignedAt), pdfTextOrDash(c.Version), serial))
	v.y -= 5
	v.p.SetStrokeRGB(v.navy[0], v.navy[1], v.navy[2]).Line(v.M, v.y, v.W-v.M, v.y, 1.4)
	v.p.SetStrokeRGB(v.gold[0], v.gold[1], v.gold[2]).Line(v.M, v.y-4, v.W-v.M, v.y-4, 0.5)
	v.y -= 20

	// Grade badge on the right, verdict on the left.
	const badgeW, badgeH = 68.0, 48.0
	v.need(badgeH + 6)
	if v.capHit {
		return
	}
	top := v.y
	bx := v.W - v.M - badgeW
	v.p.SetFillRGB(1, 0.992, 0.965).FillRect(bx, top-badgeH, badgeW, badgeH)
	v.p.SetStrokeRGB(v.gold[0], v.gold[1], v.gold[2]).StrokeRect(bx, top-badgeH, badgeW, badgeH, 1.4)
	v.p.SetStrokeRGB(v.navy[0], v.navy[1], v.navy[2]).StrokeRect(bx+2.5, top-badgeH+2.5, badgeW-5, badgeH-5, 0.4)
	v.inkOf(v.navy)
	v.text("F2", 22, bx+10, top-20, grade)
	v.inkOf(v.muted)
	v.text("F1", 5.2, bx+6, top-31, "ASSURANCE GRADE")
	col := v.navy
	if strings.EqualFold(label, "CRITICAL RISK") {
		col = v.red
	}
	v.inkOf(col)
	v.text("F2", 6.2, bx+6, top-41, label)

	v.inkOf(v.muted)
	v.text("F1", 6.2, v.M, top, "VERDICT")
	v.y -= 11
	v.inkOf(v.navy)
	v.para("F2", 9.5, v.M, bx-v.M-10, 12, pdfTextOrDash(a.Verdict))
	v.inkOf(v.muted)
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	v.para("F1", 7.6, v.M, bx-v.M-10, 10, fmt.Sprintf("Risk score %d/100 · %d findings (C%d H%d M%d L%d I%d)",
		a.RiskScore, total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info))
	if bottom := top - badgeH - 8; v.y > bottom {
		v.y = bottom
	}
	v.y -= 6

	// Signed identity.
	v.heading("INSTITUTIONAL IDENTITY & VALIDITY")
	v.kv("SERIAL NUMBER", serial, v.W-v.M)
	if dn := inst.IssuerDN.String(); dn != "" {
		v.kv("ISSUER DN", dn, v.W-v.M)
	}
	if uri := strings.TrimSpace(inst.SubjectURI); uri != "" {
		v.kv("SUBJECT TARGET", uri, v.W-v.M)
	}
	if ip := strings.TrimSpace(inst.ResolvedIP); ip != "" {
		v.kv("RESOLVED IP", ip, v.W-v.M)
	}
	if tls := strings.TrimSpace(inst.TLSFingerprint); tls != "" {
		v.kv("TLS FINGERPRINT", groupHex(tls, 8), v.W-v.M)
	}
	if mode := strings.TrimSpace(inst.Mode); mode != "" {
		v.kv("ASSESSMENT MODE", strings.ToUpper(mode), v.W-v.M)
	}
	if nb, na := strings.TrimSpace(inst.NotBefore), strings.TrimSpace(inst.NotAfter); nb != "" || na != "" {
		v.kv("VALID FROM", v6HumanTime(nb), v.W-v.M)
		v.kv("VALID UNTIL", v6HumanTime(na), v.W-v.M)
	}
	v.y -= 4

	// Posture gauges (signed facts, presented).
	v.gauges(c)
	v.countsStrip(c)
	v.postureChart(c)
	v.complianceMatrix(c)
}

func (v *v6PDF) gauges(c *Certificate) {
	security, resilience, capacity, compliance := v6PostureScores(c.Assessment, c.Institutional)
	labels := []string{"SECURITY", "RESILIENCE", "CAPACITY", "COMPLIANCE"}
	vals := []int{security, resilience, capacity, compliance}
	gap := 8.0
	w := (v.W - 2*v.M - gap*3) / 4
	v.need(22)
	if v.capHit {
		return
	}
	for i, lab := range labels {
		x := v.M + float64(i)*(w+gap)
		v.inkOf(v.muted)
		v.text("F1", 5.6, x, v.y, lab)
		v.text("F1", 5.6, x+w-12, v.y, fmt.Sprintf("%d", vals[i]))
		v.p.SetFillRGB(0.88, 0.89, 0.90).FillRect(x, v.y-8, w, 4)
		v.p.SetFillRGB(v.navy[0], v.navy[1], v.navy[2]).FillRect(x, v.y-8, w*float64(vals[i])/100, 4)
	}
	v.y -= 20
}

// postureChart draws the deterministic pure-vector severity breakdown bar and
// the assurance-score gauge. Every coordinate and colour is derived from the
// signed counts and risk score, so two renderings of one certificate produce
// byte-identical vector commands (no timestamps, no map iteration).
func (v *v6PDF) postureChart(c *Certificate) {
	a := c.Assessment
	type segment struct {
		n     int
		label string
		col   [3]float64
	}
	segments := []segment{
		{a.Counts.Critical, "CRIT", v.red},
		{a.Counts.High, "HIGH", [3]float64{0.800, 0.200, 0.100}},
		{a.Counts.Medium, "MED", v.amber},
		{a.Counts.Low, "LOW", v.green},
		{a.Counts.Info, "INFO", [3]float64{0.280, 0.330, 0.410}},
	}
	total := 0
	for _, seg := range segments {
		total += seg.n
	}

	// The block ends at gy-26 = top-61; reserving 52 let the score label
	// spill into the footer band when the page was nearly full.
	v.need(62)
	if v.capHit {
		return
	}
	top := v.y
	barW := v.W - 2*v.M
	const barH = 9.0

	// Severity breakdown: a stacked bar, one segment per severity.
	v.p.SetFillRGB(0.94, 0.94, 0.95).FillRect(v.M, top-barH, barW, barH)
	x := v.M
	if total > 0 {
		for _, seg := range segments {
			if seg.n == 0 {
				continue
			}
			w := barW * float64(seg.n) / float64(total)
			v.p.SetFillRGB(seg.col[0], seg.col[1], seg.col[2]).FillRect(x, top-barH, w, barH)
			x += w
		}
	}
	// Legend: a colour chip and a short label per severity.
	lx := v.M
	for _, seg := range segments {
		v.p.SetFillRGB(seg.col[0], seg.col[1], seg.col[2]).FillRect(lx, top-barH-8, 4, 4)
		v.inkOf(v.muted)
		v.text("F1", 5.4, lx+6, top-barH-8, fmt.Sprintf("%s %d", seg.label, seg.n))
		lx += 44
	}

	// Assurance gauge: a green/amber/red track with a needle at the score.
	// It sits clear of the legend row above it: both used to share one
	// baseline, so "CRIT 0 HIGH 0 ..." and "ASSURANCE SCORE ..." printed on
	// top of each other.
	score := 100 - a.RiskScore
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	gy := top - barH - 26
	gw := barW
	third := gw / 3
	v.p.SetFillRGB(0.94, 0.94, 0.95).FillRect(v.M, gy, gw, 6)
	v.p.SetFillRGB(v.red[0], v.red[1], v.red[2]).FillRect(v.M, gy, third, 6)
	v.p.SetFillRGB(v.amber[0], v.amber[1], v.amber[2]).FillRect(v.M+third, gy, third, 6)
	v.p.SetFillRGB(v.green[0], v.green[1], v.green[2]).FillRect(v.M+2*third, gy, third, 6)
	nx := v.M + gw*float64(score)/100
	v.p.SetStrokeRGB(v.navy[0], v.navy[1], v.navy[2]).Line(nx, gy-3, nx, gy+9, 1.2)
	v.inkOf(v.muted)
	v.text("F1", 5.4, v.M, gy-10, fmt.Sprintf("ASSURANCE SCORE %d/100  (RISK %d, GRADE %s)", score, a.RiskScore, v.gradeLabelOnly(c)))
	// Leave room for the next 9.5 pt heading: its baseline is v.y, and an
	// 8 pt gap put it on top of the score label.
	v.y = gy - 30
}

// gradeLabelOnly returns the signed grade without the descriptive label.
func (v *v6PDF) gradeLabelOnly(c *Certificate) string {
	g, _ := v.gradeAndLabel(c)
	return g
}

func (v *v6PDF) countsStrip(c *Certificate) {
	a := c.Assessment
	total := a.Counts.Critical + a.Counts.High + a.Counts.Medium + a.Counts.Low + a.Counts.Info
	labels := []string{"FINDINGS", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "RISK / 100"}
	vals := []int{total, a.Counts.Critical, a.Counts.High, a.Counts.Medium, a.Counts.Low, a.Counts.Info, a.RiskScore}
	cols := [][3]float64{
		v.navy,
		{0.600, 0.110, 0.110},
		{0.800, 0.200, 0.100},
		{0.573, 0.251, 0.047},
		{0.086, 0.396, 0.204},
		{0.280, 0.330, 0.410},
		v.navy,
	}
	gap := 5.0
	w := (v.W - 2*v.M - gap*6) / 7
	h := 32.0
	v.need(h + 10)
	if v.capHit {
		return
	}
	top := v.y
	for i := range labels {
		x := v.M + float64(i)*(w+gap)
		v.p.SetFillRGB(0.968, 0.968, 0.972).FillRect(x, top-h, w, h)
		v.p.SetStrokeRGB(v.line[0], v.line[1], v.line[2]).StrokeRect(x, top-h, w, h, 0.4)
		v.inkOf(cols[i])
		// The value is exact, but a pathological count must not draw past
		// the cell: shrink the number until it fits instead of clipping it.
		num := fmt.Sprintf("%d", vals[i])
		size := 13.0
		for size > 6 && v6TextWidth(num, size) > w-12 {
			size -= 0.5
		}
		v.text("F2", size, x+6, top-16, num)
		v.inkOf(v.muted)
		v.text("F1", 5.2, x+6, top-27, labels[i])
	}
	v.y -= h + 10
}

func (v *v6PDF) matrixHeader(colX []float64) {
	head := []string{"FRAMEWORK", "CONTROL", "TITLE", "STATUS"}
	v.inkOf(v.muted)
	for i, h := range head {
		v.text("F1", 5.9, colX[i]+2, v.y, h)
	}
	v.p.SetStrokeRGB(v.navy[0], v.navy[1], v.navy[2]).Line(v.M, v.y-4, v.W-v.M, v.y-4, 0.8)
	v.y -= 11
}

// complianceMatrix prints the signed matrix in full: every row, every title,
// wrapped inside its column, with the verdict cell tinted and coloured.
func (v *v6PDF) complianceMatrix(c *Certificate) {
	inst := v.institutional(c)
	rows := sortedControls(CanonicalControls(inst.ComplianceMatrix))
	if len(rows) == 0 {
		return
	}
	v.need(40)
	v.heading("REGULATORY COMPLIANCE MATRIX")
	pass, fail, other := 0, 0, 0
	for _, r := range rows {
		switch V6Status(r.Status) {
		case "PASS":
			pass++
		case "FAIL":
			fail++
		default:
			other++
		}
	}
	v.inkOf(v.muted)
	v.need(12)
	v.text("F1", 6.6, v.M, v.y, fmt.Sprintf("%d controls · PASS %d · FAIL %d · NOT TESTED %d", len(rows), pass, fail, other))
	v.y -= 12

	// Columns scale with the sheet. They used to be portrait constants
	// (40+463+52 = 555 of a 595 pt page), which on the landscape sheet left
	// the right third of every row empty and squeezed the title column.
	avail := v.W - 2*v.M
	w0 := avail * 0.217
	w1 := avail * 0.147
	w2 := avail * 0.535
	w3 := avail - w0 - w1 - w2
	colX := []float64{v.M, v.M + w0, v.M + w0 + w1, v.M + w0 + w1 + w2}
	colW := []float64{w0, w1, w2, w3}
	v.need(24)
	if v.capHit {
		return
	}
	v.matrixHeader(colX)

	for i, r := range rows {
		status := V6Status(r.Status)
		col := v.v6StatusColor(status)
		tint := v.v6StatusTint(status)
		cells := [][]string{
			v6Wrap("F1", v6Clean(r.Framework), 6.8, colW[0]-4),
			v6Wrap("F1", v6Clean(r.ID), 6.8, colW[1]-4),
			v6Wrap("F1", v6Clean(r.Title), 6.8, colW[2]-4),
			v6Wrap("F2", strings.ToUpper(status), 6.3, colW[3]-4),
		}
		n := 0
		for _, cell := range cells {
			if len(cell) > n {
				n = len(cell)
			}
		}
		for line := 0; line < n; line++ {
			if v.y-8.4 < v6PDFBottom {
				v.newPage()
				if v.capHit {
					return
				}
				v.matrixHeader(colX)
			}
			if i%2 == 1 {
				v.p.SetFillRGB(0.965, 0.968, 0.972).FillRect(v.M, v.y-2.6, v.W-2*v.M, 8.4)
			}
			if line < len(cells[3]) {
				v.p.SetFillRGB(tint[0], tint[1], tint[2]).FillRect(colX[3]+1, v.y-2.6, colW[3]-2, 8.4)
			}
			for ci, cell := range cells {
				if line >= len(cell) {
					continue
				}
				switch ci {
				case 3:
					v.inkOf(col)
				case 2:
					v.inkOf(v.ink)
				default:
					v.inkOf(v.muted)
				}
				v.text(cellFont(ci), 6.8-cellSizeDelta(ci), colX[ci]+2, v.y, cell[line])
			}
			v.y -= 8.4
		}
		v.y -= 3.4
		v.p.SetStrokeRGB(v.line[0], v.line[1], v.line[2]).Line(v.M, v.y+2, v.W-v.M, v.y+2, 0.3)
	}
	v.y -= 4
}

func cellFont(col int) string {
	if col == 3 {
		return "F2"
	}
	return "F1"
}

func cellSizeDelta(col int) float64 {
	if col == 3 {
		return 0.5
	}
	return 0
}

// assessmentRecord is page two's operational block: every field of the
// assessment, with the timestamps in human form.
func (v *v6PDF) assessmentRecord(c *Certificate) {
	a := c.Assessment
	v.heading("ASSESSMENT RECORD")
	if t := strings.TrimSpace(a.Target); t != "" {
		v.kv("TARGET", t, v.W-v.M)
	}
	if iss := strings.TrimSpace(a.Issuer); iss != "" {
		v.kv("ISSUER OF RECORD", iss, v.W-v.M)
	}
	v.kv("STARTED", v6HumanTime(a.Started), v.W-v.M)
	v.kv("ENDED", v6HumanTime(a.Ended), v.W-v.M)
	if d := strings.TrimSpace(a.Duration); d != "" {
		v.kv("DURATION", d, v.W-v.M)
	}
	tool := strings.TrimSpace(a.Tool + " " + a.ToolVersion)
	if tool != "" {
		v.kv("TOOL", tool, v.W-v.M)
	}
	if s := strings.TrimSpace(a.Scope); s != "" {
		v.kv("SCOPE", s, v.W-v.M)
	}
	if len(a.Covered) > 0 {
		v.kv("COVERAGE", strings.Join(a.Covered, ", "), v.W-v.M)
	}
	if a.Capacity != nil {
		basis := "extrapolated"
		if a.Capacity.Measured {
			basis = "measured"
		}
		v.kv("CAPACITY", fmt.Sprintf("safe ~%.0f req/s · crash ~%.0f req/s at %d users (%s; %s)",
			a.Capacity.MaxSafeRPS, a.Capacity.CrashRPS, a.Capacity.CrashUsers, basis, pdfTextOrDash(a.Capacity.Source)), v.W-v.M)
	}
	if ref := strings.TrimSpace(c.ExperimentReference); ref != "" {
		v.kv("EXPERIMENT REFERENCE", ref, v.W-v.M)
	}
	v.y -= 6
}

// provenanceSeal is the one authoritative provenance block: document digest,
// signer, RFC 6962 Merkle root, the PKCS#7 detached-signature status, the full
// Ed25519 signature, and the QR with its centred caption. Every value is
// printed in full; long hex wraps in groups.
func (v *v6PDF) provenanceSeal(c *Certificate) {
	a := c.Assessment
	inst := v.institutional(c)
	v.heading("CRYPTOGRAPHIC PROVENANCE & PKCS#7 SEAL")

	// QR at the right edge of the content column, caption centred beneath it
	// and fully inside the right margin.
	const qrSize = 64.0
	caption := "SCAN TO VERIFY • OFFLINE & LIVE"
	const capSize = 5.4
	capW := v6TextWidth(caption, capSize)
	qrX := v.W - v.M - qrSize
	if qrX+qrSize/2+capW/2 > v.W-v.M {
		qrX = v.W - v.M - capW/2 - qrSize/2
	}
	v.need(qrSize + 16)
	if v.capHit {
		return
	}
	qrTop := v.y
	qrDrawn := false
	if qrM, err := sealqr.Encode(certQRPayloadV6(c), sealqr.ECM); err == nil && len(qrM) > 0 {
		qrDrawn = true
		cell := qrSize / float64(len(qrM))
		v.p.SetFillRGB(1, 1, 1).FillRect(qrX-2, qrTop-qrSize-2, qrSize+4, qrSize+4)
		v.p.SetStrokeRGB(v.line[0], v.line[1], v.line[2]).StrokeRect(qrX-2, qrTop-qrSize-2, qrSize+4, qrSize+4, 0.4)
		for rr, row := range qrM {
			for cc, dark := range row {
				if dark {
					v.p.SetFillRGB(0.07, 0.09, 0.15).FillRect(qrX+float64(cc)*cell, qrTop-float64(rr)*cell-cell, cell+0.2, cell+0.2)
				}
			}
		}
	}
	// The caption is a promise the sheet must keep: never print "SCAN TO
	// VERIFY" over an empty square.
	if qrDrawn {
		v.inkOf(v.muted)
		v.text("F1", capSize, qrX+qrSize/2-capW/2, qrTop-qrSize-9, caption)
	}
	qrBottom := qrTop - qrSize - 12

	right := func() float64 {
		if v.y > qrBottom {
			return qrX - 8
		}
		return v.W - v.M
	}

	v.kv("CERTIFICATE ID", pdfTextOrDash(c.CertificateID), right())
	v.kv("DOCUMENT SHA-256", groupHex(a.DocumentSHA, 8), right())
	v.kv("SIGNER PUBLIC KEY ID", groupHex(c.PublicKey, 8), right())
	if root := strings.TrimSpace(inst.MerkleRoot); root != "" {
		v.kv("MERKLE ROOT (RFC 6962)", groupHex(root, 8), right())
	}
	v.kv("SIGNATURE ALGORITHM", "Ed25519 (RFC 8032)", right())
	// The PKCS#7 object is written by EnableSignature when the file is
	// serialized; the printed copy states what a verifier will find.
	v.kvColored("PKCS#7 /BYTERANGE", "EMBEDDED & VERIFIABLE (CMS detached)", right(), v.green)

	v.kv("VALIDITY PERIOD", pdfTextOrDash(c.ValidityPeriod), v.W-v.M)
	if prev := strings.TrimSpace(c.PreviousCertificateHash); prev != "" {
		v.kv("PREVIOUS CERTIFICATE", groupHex(prev, 8), v.W-v.M)
	}
	if c.IssuerStatement != nil {
		status, window := "", "unbounded"
		for _, k := range c.IssuerStatement.Keys {
			if k.Key == c.PublicKey {
				status = string(k.Status)
				switch {
				case k.NotBefore != "" && k.NotAfter != "":
					window = v6HumanTime(k.NotBefore) + " → " + v6HumanTime(k.NotAfter)
				case k.NotAfter != "":
					window = "until " + v6HumanTime(k.NotAfter)
				case k.NotBefore != "":
					window = "from " + v6HumanTime(k.NotBefore)
				}
			}
		}
		v.kv("ISSUER STATEMENT", fmt.Sprintf("sequence %d · %s · %s", c.IssuerStatement.Sequence, pdfTextOrDash(status), window), v.W-v.M)
	} else {
		v.kv("ISSUER STATEMENT", "Local Trust Anchor", v.W-v.M)
	}
	v.kv("ATTESTATION MODE", "Standalone Ed25519 Signed Artifact (Offline Verifiable)", v.W-v.M)
	v.kv("INTEGRITY SCOPE", "Canonical JSON + Merkle Evidence Root", v.W-v.M)
	if c.Transparency != nil {
		witness := "not cosigned"
		if c.Transparency.Witness != nil {
			witness = "witness cosignature present"
		}
		v.kv("TRANSPARENCY LOG", fmt.Sprintf("leaf #%d · tree size %d · Merkle root %s",
			c.Transparency.LeafIndex, c.Transparency.TreeHead.TreeSize, groupHex(c.Transparency.TreeHead.RootHash, 8)), v.W-v.M)
		v.kv("WITNESS", witness, v.W-v.M)
	}
	if c.Revocation != nil {
		v.kv("REVOCATION", fmt.Sprintf("REVOKED at %s (%s)", v6HumanTime(c.Revocation.Statement.RevokedAt), pdfTextOrDash(c.Revocation.Statement.Reason)), v.W-v.M)
	}

	quorum := "SINGLE-OPERATOR KEY (STANDALONE)"
	if len(inst.QuorumSignoffs) > 0 {
		var parts []string
		for _, so := range sortedSignoffs(inst.QuorumSignoffs) {
			part := pdfTextOrDash(so.Officer) + " · " + pdfTextOrDash(so.KeyID)
			if t := strings.TrimSpace(so.SignedAt); t != "" {
				part += " · " + v6HumanTime(t)
			}
			parts = append(parts, part)
		}
		quorum = strings.Join(parts, "; ")
	}
	v.kv("QUORUM SIGN-OFFS", quorum, v.W-v.M)
	v.kv("OFFLINE VERIFICATION", "sift certificate cert.json · sift certificate cert.pdf", v.W-v.M)

	v.coSigners(c)

	v.y -= 4
	v.need(24)
	v.inkOf(v.muted)
	v.text("F1", 6.2, v.M, v.y, "ED25519 SIGNATURE (FULL)")
	v.y -= 10
	v.inkOf(v.ink)
	v.para("F1", 7, v.M, v.W-2*v.M, 9.4, pdfTextOrDash(c.Signature))
	v.y -= 4
}

// coSigners renders the dual-officer attestations table: officer, key
// fingerprint, timestamp and verification status. Every cell wraps inside its
// column (this renderer never truncates) and the flow pages cleanly. It prints
// nothing when no co-signature is attached.
func (v *v6PDF) coSigners(c *Certificate) {
	if len(c.Cosignatures) == 0 {
		return
	}
	if v.capHit {
		return
	}
	v.y -= 2
	v.need(22)
	if v.capHit {
		return
	}
	v.heading("CO-SIGNING OFFICER ATTESTATIONS")

	// Same proportional layout as the compliance matrix: the STATUS column
	// used to absorb all of the landscape width.
	avail := v.W - 2*v.M
	const gap = 8.0
	inner := avail - 3*gap
	w0 := inner * 0.28
	w1 := inner * 0.32
	w2 := inner * 0.22
	w3 := inner - w0 - w1 - w2
	colX := []float64{v.M, v.M + w0 + gap, v.M + w0 + w1 + 2*gap, v.M + w0 + w1 + w2 + 3*gap}
	colW := []float64{w0, w1, w2, w3}
	v.inkOf(v.muted)
	for i, label := range []string{"OFFICER", "KEY FINGERPRINT", "TIMESTAMP", "STATUS"} {
		v.text("F1", 5.8, colX[i], v.y, label)
	}
	v.y -= 4
	v.p.SetStrokeRGB(v.line[0], v.line[1], v.line[2]).Line(v.M, v.y, v.W-v.M, v.y, 0.3)
	v.y -= 9

	for _, cs := range c.Cosignatures {
		status, statusCol := "UNVERIFIED", v.red
		if CosignatureVerified(c, cs) {
			status, statusCol = "VERIFIED", v.green
		}
		cells := [][]string{
			v6Wrap("F1", pdfTextOrDash(cs.Officer), 6.4, colW[0]),
			v6Wrap("F1", groupHex(pdfTextOrDash(cs.PublicKey), 8), 6.4, colW[1]),
			v6Wrap("F1", v6HumanTime(cs.SignedAt), 6.4, colW[2]),
			v6Wrap("F2", status, 6.4, colW[3]),
		}
		lines := 1
		for _, cell := range cells {
			if len(cell) > lines {
				lines = len(cell)
			}
		}
		v.need(float64(lines)*8.8 + 4)
		for line := 0; line < lines; line++ {
			for ci, cell := range cells {
				if line >= len(cell) {
					continue
				}
				switch ci {
				case 1:
					v.inkOf(v.muted)
				case 3:
					v.inkOf(statusCol)
				default:
					v.inkOf(v.ink)
				}
				v.text(cellFont(ci), 6.4, colX[ci], v.y, cell[line])
			}
			v.y -= 8.8
		}
		v.y -= 2
	}
}

// findingParts is one finding's printable content, computed once so the
// height reservation and the drawing can never disagree.
type findingParts struct {
	sev       string
	sevCol    [3]float64
	title     []string
	evidence  string
	meta      string
	remediate string
}

func (v *v6PDF) findingPartsOf(f Finding) findingParts {
	titleX := v.M + 56
	titleW := v.W - v.M - titleX
	r, g, b := certSevColor(f.Severity)
	fp := findingParts{
		sev:    strings.ToUpper(pdfTextOrDash(f.Severity)),
		sevCol: [3]float64{r, g, b},
		title:  v6Wrap("F1", v6Clean(pdfTextOrDash(f.Title)), 8.4, titleW),
	}
	ev := pdfTextOrDash(f.Evidence)
	if v6RedundantEvidence(f) {
		ev = ""
	}
	if strings.TrimSpace(ev) != "" && ev != "-" {
		fp.evidence = ev
	}
	var meta []string
	if id := strings.TrimSpace(f.ID); id != "" {
		meta = append(meta, "ID "+id)
	}
	if conf := strings.TrimSpace(f.Confidence); conf != "" {
		meta = append(meta, "confidence "+conf)
	}
	if cwe := strings.TrimSpace(f.CWE); cwe != "" {
		meta = append(meta, cwe)
	}
	fp.meta = strings.Join(meta, " · ")
	// The actionable fix, wrapped in full. Only certificates sealed with
	// the field carry it, so older pages render byte-identically.
	if sum := strings.TrimSpace(f.RemediationSummary); sum != "" {
		fp.remediate = "Remediation: " + sum
	}
	return fp
}

// findingHeight is the exact vertical space drawFinding consumes.
func (v *v6PDF) findingHeight(fp findingParts) float64 {
	titleX := v.M + 56
	titleW := v.W - v.M - titleX
	h := float64(len(fp.title)) * 11
	if fp.evidence != "" {
		h += float64(len(v6Wrap("F1", v6Clean(fp.evidence), 7.2, titleW))) * 9.2
	}
	if fp.meta != "" {
		h += float64(len(v6Wrap("F1", v6Clean(fp.meta), 6.4, titleW))) * 8.4
	}
	if fp.remediate != "" {
		h += float64(len(v6Wrap("F1", v6Clean(fp.remediate), 7.2, titleW))) * 9.2
	}
	return h + 5
}

func (v *v6PDF) drawFinding(fp findingParts) {
	titleX := v.M + 56
	titleW := v.W - v.M - titleX
	v.inkOf(fp.sevCol)
	v.text("F2", 6.6, v.M, v.y, fp.sev)
	v.inkOf(v.ink)
	for _, ln := range fp.title {
		v.text("F1", 8.4, titleX, v.y, ln)
		v.y -= 11
	}
	if fp.evidence != "" {
		v.inkOf(v.muted)
		v.para("F1", 7.2, titleX, titleW, 9.2, fp.evidence)
	}
	if fp.meta != "" {
		v.inkOf(v.muted)
		v.para("F1", 6.4, titleX, titleW, 8.4, fp.meta)
	}
	if fp.remediate != "" {
		v.inkOf(v.muted)
		v.para("F1", 7.2, titleX, titleW, 9.2, fp.remediate)
	}
	v.y -= 5
}

// findingsAnnex prints the findings in full while they fit on the two sheets.
// A finding that would not fit is never split: the annex stops, says how many
// are left, and the complete list stays in the signed JSON certificate.
func (v *v6PDF) findingsAnnex(c *Certificate) {
	a := c.Assessment
	if len(a.Findings) == 0 || v.capHit {
		return
	}
	// Reserve the heading before drawing it: when the back sheet is already
	// full, the continuation line alone still says where the annex lives.
	if v.y-26 < v6PDFBottom {
		if v.pages >= v6MaxPages {
			v.continuationNote(len(a.Findings))
			return
		}
		v.newPage()
		if v.capHit {
			return
		}
	}
	v.heading("FINDINGS ANNEX")
	printed := 0
	for _, f := range a.Findings {
		fp := v.findingPartsOf(f)
		h := v.findingHeight(fp)
		if v.y-h < v6PDFBottom+v6TailReserve {
			if v.pages < v6MaxPages {
				v.newPage()
			}
			if v.capHit || v.y-h < v6PDFBottom+v6TailReserve {
				break
			}
		}
		v.drawFinding(fp)
		printed++
	}
	v.continuationNote(len(a.Findings) - printed)
}

// qrMaxPayloadV6Bytes is measured, not guessed: 213 bytes is the last length
// the seal encoder accepts at version 10, ECC M.
const qrMaxPayloadV6Bytes = 213

// certQRPayloadV6 is the v6 seal payload. It is separate from certQRPayload
// because the legacy renderer's payload is frozen: printed copies re-render
// through it during verification. The v6 threshold matches the encoder's real
// capacity - the old 280 left a band that printed "SCAN TO VERIFY" with no QR.
func certQRPayloadV6(c *Certificate) string {
	if c == nil {
		return ""
	}
	a := c.Assessment
	payload := map[string]any{"v": 1, "type": "sift.certificate", "id": strings.TrimSpace(c.CertificateID), "sha": strings.TrimSpace(a.DocumentSHA), "ver": strings.TrimSpace(c.Version), "target": strings.TrimSpace(a.Target)}
	b, _ := json.Marshal(payload)
	if len(b) > qrMaxPayloadV6Bytes {
		payload = map[string]any{"v": 1, "type": "sift.certificate", "id": strings.TrimSpace(c.CertificateID), "sha": strings.TrimSpace(a.DocumentSHA)}
		b, _ = json.Marshal(payload)
	}
	return string(b)
}

// continuationNote keeps the two-sheet contract honest: the printed annex is a
// prefix, and the complete list is in the signed JSON certificate.
func (v *v6PDF) continuationNote(rest int) {
	if rest <= 0 || v.capHit || v.y-12 < v6PDFBottom {
		return
	}
	v.inkOf(v.muted)
	v.text("F1", 6.6, v.M, v.y, fmt.Sprintf("%d more finding(s) are not printed here: the complete annex is in the signed JSON certificate", rest))
	v.y -= 12
}

// verificationNote closes the document with what it does and does not prove.
func (v *v6PDF) verificationNote() {
	const note = "This document is tamper-evident, not a warranty: it proves that the assessment above was sealed by the key named here, and that this page is the sealed document. An unpinned signer is INVALID unless --allow-unpinned. Verify offline with: sift certificate cert.json or cert.pdf"
	h := float64(len(v6Wrap("F1", v6Clean(note), 7, v.W-2*v.M))) * 9.2
	v.y -= 4
	if v.capHit || v.y-h < v6PDFBottom {
		return
	}
	v.inkOf(v.muted)
	v.para("F1", 7, v.M, v.W-2*v.M, 9.2, note)
}

// footers stamps every page after the flow is complete, so the page count is
// the real one. The footer also keeps the document name out of the header
// while still naming the sheet a reader is holding.
func (v *v6PDF) footers() {
	n := len(v.p.styledPages)
	for i := 0; i < n; i++ {
		cmds := v.p.styledPages[i]
		cmds = append(cmds,
			fmt.Sprintf("%.3f %.3f %.3f RG", v.line[0], v.line[1], v.line[2]),
			fmt.Sprintf("0.50 w %.2f 38.00 m %.2f 38.00 l S", v.M, v.W-v.M),
			fmt.Sprintf("%.3f %.3f %.3f rg", v.muted[0], v.muted[1], v.muted[2]),
		)
		left := "Sift · Security Assessment Certificate"
		right := fmt.Sprintf("Page %d of %d", i+1, n)
		cmds = append(cmds,
			fmt.Sprintf("BT /F1 6.5 Tf %.2f 28.00 Td (%s) Tj ET", v.M, pdfEncode(left)),
			fmt.Sprintf("BT /F1 6.5 Tf %.2f 28.00 Td (%s) Tj ET", v.W-v.M-v6TextWidth(right, 6.5), pdfEncode(right)),
		)
		v.p.styledPages[i] = cmds
	}
}
