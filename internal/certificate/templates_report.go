package certificate

// templates_report.go binds a `sift templates --json` result into a
// certificate. Like PentestReport it ignores unknown fields, so a newer
// templates output still certifies, and it states only what the run covered.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TemplatesVuln is one finding of a templates run, including the ss-cert/v3
// evidence tuple.
type TemplatesVuln struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe"`
	URL         string   `json:"url"`
	Parameter   string   `json:"parameter"`
	Confidence  string   `json:"confidence"`
	Evidence    string   `json:"evidence"`
	Impact      string   `json:"impact"`
	Remediation string   `json:"remediation"`
	PoC         string   `json:"poc"`
	References  []string `json:"references"`
}

// TemplatesReport mirrors the `sift templates --json` fields used for
// certification.
type TemplatesReport struct {
	Target    string          `json:"target"`
	Templates int             `json:"templates"`
	Found     int             `json:"found"`
	Findings  []TemplatesVuln `json:"findings"`
	Errors    []string        `json:"errors,omitempty"`
	StartedAt time.Time       `json:"started_at"`
	Duration  time.Duration   `json:"duration"`
}

// IsTemplatesReport reports whether raw looks like a `sift templates --json`
// result rather than a pentest report: both carry "target", but only the
// templates result has "templates" and a "findings" array.
func IsTemplatesReport(raw []byte) bool {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	if _, ok := probe["templates"]; !ok {
		return false
	}
	_, ok := probe["findings"]
	return ok
}

// ParseTemplatesReport decodes a templates JSON result.
func ParseTemplatesReport(raw []byte) (TemplatesReport, error) {
	var r TemplatesReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return TemplatesReport{}, fmt.Errorf("parse templates report: %w", err)
	}
	if strings.TrimSpace(r.Target) == "" {
		return TemplatesReport{}, errors.New("parse templates report: no target field — this does not look like a templates result")
	}
	if r.Templates < 0 {
		return TemplatesReport{}, fmt.Errorf("parse templates report: templates %d is negative", r.Templates)
	}
	if r.Found != len(r.Findings) {
		return TemplatesReport{}, fmt.Errorf("parse templates report: found %d does not match %d findings", r.Found, len(r.Findings))
	}
	if r.StartedAt.IsZero() {
		return TemplatesReport{}, errors.New("parse templates report: started_at is missing (re-run with this build)")
	}
	if r.Duration <= 0 {
		return TemplatesReport{}, errors.New("parse templates report: duration must be greater than zero")
	}
	for i, f := range r.Findings {
		if strings.TrimSpace(f.ID) == "" {
			return TemplatesReport{}, fmt.Errorf("parse templates report: finding %d has no id", i)
		}
	}
	return r, nil
}

// Counts is the severity histogram of the run's findings.
func (r TemplatesReport) Counts() Counts {
	var c Counts
	for _, f := range r.Findings {
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.Info++
		}
	}
	return c
}

// BuildTemplatesAssessment folds a templates result into the signed payload.
// risk/grade/verdict are passed by the caller so the shared scoring ladder
// stays in one place; this package only records what the run produced.
func BuildTemplatesAssessment(r TemplatesReport, issuer, toolVersion string, risk int, grade, verdict string) Assessment {
	started := r.StartedAt.UTC().Format(time.RFC3339Nano)
	ended := r.StartedAt.Add(r.Duration).UTC().Format(time.RFC3339Nano)

	counts := r.Counts()

	// OWASP Top 10 is not assessed by a template run: 0 here is "not
	// measured", and Profile marks it so a reader is not misled.
	a := NewFromPentest(r.Target, "", issuer, toolVersion,
		risk, grade, verdict, counts, 0, started, ended, r.Duration.String())
	a.Profile = "templates"
	for _, f := range r.Findings {
		a.Findings = append(a.Findings, Finding{
			ID:          f.ID,
			Severity:    f.Severity,
			Title:       f.Title,
			Evidence:    f.Evidence,
			URL:         f.URL,
			Category:    f.Category,
			Parameter:   f.Parameter,
			CWE:         f.CWE,
			Confidence:  findingConfidence(f.Confidence, f.Evidence),
			Impact:      f.Impact,
			Remediation: f.Remediation,
			PoC:         f.PoC,
			References:  append([]string(nil), f.References...),
		})
	}
	a.Covered = []string{"templates"}
	return a
}

// findingConfidence prefers the report's structured confidence, falling back
// to the "confidence=<label>;" prefix the intrusive probes put in Evidence, so
// the signed certificate exposes the grade as a field rather than prose.
func findingConfidence(given, evidence string) string {
	if c := strings.TrimSpace(given); c != "" {
		return c
	}
	const prefix = "confidence="
	if !strings.HasPrefix(strings.ToLower(evidence), prefix) {
		return ""
	}
	rest := evidence[len(prefix):]
	if end := strings.IndexAny(rest, "; "); end > 0 {
		return rest[:end]
	}
	return rest
}
