package certificate_test

import (
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

const templatesSample = `{
  "target": "http://127.0.0.1:8120",
  "templates": 3,
  "found": 2,
  "findings": [
    {"id": "t-high", "severity": "high", "title": "Exposed admin", "category": "template",
     "url": "http://127.0.0.1:8120/admin", "cwe": "CWE-200", "confidence": "confirmed",
     "evidence": "HTTP 200", "impact": "credential exposure", "remediation": "restrict access",
     "poc": "curl -s http://127.0.0.1:8120/admin", "references": ["https://cwe.mitre.org/data/definitions/200.html"]},
    {"id": "t-info", "severity": "info", "title": "Server banner", "url": "http://127.0.0.1:8120/",
     "evidence": "confidence=heuristic; reflected marker only"}
  ],
  "started_at": "2026-12-08T17:00:00Z",
  "duration": 1500000000
}`

func TestParseTemplatesReport(t *testing.T) {
	r, err := certificate.ParseTemplatesReport([]byte(templatesSample))
	if err != nil {
		t.Fatalf("ParseTemplatesReport: %v", err)
	}
	if r.Target != "http://127.0.0.1:8120" || r.Templates != 3 || r.Found != 2 {
		t.Fatalf("report = %+v", r)
	}
	if !r.StartedAt.Equal(time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)) || r.Duration != 1500*time.Millisecond {
		t.Fatalf("timing = %v %v", r.StartedAt, r.Duration)
	}
}

func TestParseTemplatesReportRejectsInconsistent(t *testing.T) {
	cases := map[string]string{
		"no target":      `{"templates":1,"found":0,"findings":[],"started_at":"2026-12-08T17:00:00Z","duration":1000000000}`,
		"found mismatch": `{"target":"http://x","found":2,"findings":[],"started_at":"2026-12-08T17:00:00Z","duration":1000000000}`,
		"no started_at":  `{"target":"http://x","found":0,"findings":[]}`,
		"zero duration":  `{"target":"http://x","found":0,"findings":[],"started_at":"2026-12-08T17:00:00Z"}`,
	}
	for name, raw := range cases {
		if _, err := certificate.ParseTemplatesReport([]byte(raw)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBuildTemplatesAssessment(t *testing.T) {
	r, err := certificate.ParseTemplatesReport([]byte(templatesSample))
	if err != nil {
		t.Fatal(err)
	}
	a := certificate.BuildTemplatesAssessment(r, "tester", "0.19.0", 42, "D", "HIGH RISK -- Urgent remediation recommended")
	if a.Profile != "templates" {
		t.Errorf("profile = %q, want templates", a.Profile)
	}
	if a.Counts != (certificate.Counts{High: 1, Info: 1}) {
		t.Errorf("counts = %+v", a.Counts)
	}
	if len(a.Findings) != 2 {
		t.Fatalf("findings = %d", len(a.Findings))
	}
	if a.Findings[0].URL != "http://127.0.0.1:8120/admin" || a.Findings[0].PoC == "" || a.Findings[0].CWE != "CWE-200" {
		t.Errorf("v3 evidence tuple lost: %+v", a.Findings[0])
	}
	// An evidence-prefixed confidence becomes a signed field, not prose.
	if a.Findings[1].Confidence != "heuristic" {
		t.Errorf("confidence not lifted from evidence: %+v", a.Findings[1])
	}
	if len(a.Covered) != 1 || a.Covered[0] != "templates" {
		t.Errorf("covered = %v", a.Covered)
	}
	if err := certificate.ValidateAssessmentInput(a); err != nil {
		t.Errorf("ValidateAssessmentInput: %v", err)
	}
	if !strings.HasPrefix(a.Started, "2026-12-08T17:00:00") {
		t.Errorf("started = %q", a.Started)
	}
}
