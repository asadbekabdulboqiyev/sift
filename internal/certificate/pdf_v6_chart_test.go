package certificate

// pdf_v6_chart_test.go - the vector severity bar and assurance gauge: bounded
// geometry and deterministic output.

import (
	"regexp"
	"strconv"
	"testing"
)

var (
	v6RectCommand = regexp.MustCompile(`^(-?[0-9.]+) (-?[0-9.]+) (-?[0-9.]+) (-?[0-9.]+) re f$`)
	v6LineCommand = regexp.MustCompile(`^([0-9.]+) w (-?[0-9.]+) (-?[0-9.]+) m (-?[0-9.]+) (-?[0-9.]+) l S$`)
)

// v6VectorCommands collects every filled rectangle and stroked line.
func v6VectorCommands(t *testing.T, c *Certificate) (rects [][4]float64, lines [][4]float64) {
	t.Helper()
	p, err := buildStyledCertV6PDF(c, nil)
	if err != nil {
		t.Fatalf("buildStyledCertV6PDF: %v", err)
	}
	parse := func(s string) float64 {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("bad coordinate %q", s)
		}
		return f
	}
	for _, cmds := range p.styledPages {
		for _, cmd := range cmds {
			if m := v6RectCommand.FindStringSubmatch(cmd); m != nil {
				rects = append(rects, [4]float64{parse(m[1]), parse(m[2]), parse(m[3]), parse(m[4])})
			}
			if m := v6LineCommand.FindStringSubmatch(cmd); m != nil {
				lines = append(lines, [4]float64{parse(m[2]), parse(m[3]), parse(m[4]), parse(m[5])})
			}
		}
	}
	return rects, lines
}

func TestV6PostureChartVectorBounds(t *testing.T) {
	rects, lines := v6VectorCommands(t, hostileV6Cert())
	if len(rects) < 12 {
		t.Fatalf("vector rectangles = %d, the chart was not drawn", len(rects))
	}
	if len(lines) < 2 {
		t.Fatalf("vector lines = %d, the gauge needle was not drawn", len(lines))
	}
	for _, r := range rects {
		x, y, w, h := r[0], r[1], r[2], r[3]
		if x == 0 && y == 0 {
			continue // the full-page paper background
		}
		if w < 0 || h < 0 {
			t.Errorf("negative rectangle size: %v", r)
		}
		if x < 20 || y < 25 || x+w > pdfPageWidth-25 || y+h > pdfPageHeight-25 {
			t.Errorf("rectangle outside the frame: %v", r)
		}
	}
	for _, l := range lines {
		for i := 0; i < 4; i += 2 {
			if l[i] < 20 || l[i] > pdfPageWidth-25 || l[i+1] < 25 || l[i+1] > pdfPageHeight-25 {
				t.Errorf("line endpoint outside the frame: %v", l)
			}
		}
	}
}

func TestV6PostureChartDeterministic(t *testing.T) {
	c := hostileV6Cert()
	r1, l1 := v6VectorCommands(t, c)
	r2, l2 := v6VectorCommands(t, c)
	if len(r1) != len(r2) || len(l1) != len(l2) {
		t.Fatalf("vector command counts differ between renders: %d/%d vs %d/%d", len(r1), len(l1), len(r2), len(l2))
	}
	for i := range r1 {
		if r1[i] != r2[i] {
			t.Fatalf("rect %d differs between renders: %v vs %v", i, r1[i], r2[i])
		}
	}
	for i := range l1 {
		if l1[i] != l2[i] {
			t.Fatalf("line %d differs between renders: %v vs %v", i, l1[i], l2[i])
		}
	}
}
