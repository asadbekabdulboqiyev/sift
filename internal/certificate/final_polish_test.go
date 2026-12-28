package certificate

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderHTML_A4PortraitMarkers(t *testing.T) {
	c := &Certificate{Version: VersionV4, Assessment: Assessment{Target: "https://example.com", Grade: "B", RiskScore: 20, Verdict: "ok", Scope: "scope", Tool: "Sift", ToolVersion: "v1", Started: "2026-01-01T00:00:00Z", Ended: "2026-01-01T00:01:00Z", Duration: "1m", SignedAt: "2026-01-01T00:01:00Z"}}
	html := HTML(c)
	for _, want := range []string{"size: A4 portrait", "width: 210mm", "max-width: 794px", "297mm"} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing A4 marker %q", want)
		}
	}
}

func TestRenderPDF_NonEmptyA4(t *testing.T) {
	c := &Certificate{Version: VersionV4, Assessment: Assessment{Target: "https://example.com", Grade: "B", RiskScore: 20, Verdict: "ok", Scope: "scope", Tool: "Sift", ToolVersion: "v1", Started: "2026-01-01T00:00:00Z", Ended: "2026-01-01T00:01:00Z", Duration: "1m", SignedAt: "2026-01-01T00:01:00Z"}}
	pdf, err := RenderPDF(c)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if len(pdf) < 1000 {
		t.Fatalf("pdf too small: %d", len(pdf))
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("missing PDF header")
	}
	if !bytes.Contains(pdf, []byte("/MediaBox [0 0 595.28 841.89]")) {
		t.Fatalf("missing A4 portrait mediabox")
	}
}

func TestCanonicalGradeParity(t *testing.T) {
	a := NewFromPentest("https://example.com", "scope", "issuer", "v1", 20, "A+", "ok", Counts{}, 0, "s", "e", "1s")
	if a.Grade != AssuranceGradeFor(Assessment{RiskScore: 20, Grade: "A+"}) {
		t.Fatalf("grade not canonicalized: got %q", a.Grade)
	}
	if a.Grade != "B" {
		t.Fatalf("expected B for risk 20, got %q", a.Grade)
	}
	if a.RiskScore != 20 {
		t.Fatalf("risk score changed: %d", a.RiskScore)
	}
}
