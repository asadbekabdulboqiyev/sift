package main

// cmd_audit_autopilot_battery_test.go - pins the finding-normalization helpers
// the audit pipeline uses before anything is signed.

import (
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// TestNormalizeSeverityFoldsToTheKnownVocabulary: anything the scanner emits
// lands in exactly one of the five known severities, and unknown words are
// informational - never silently escalated.
func TestNormalizeSeverityFoldsToTheKnownVocabulary(t *testing.T) {
	cases := map[string]string{
		"HIGH": "high", " Critical ": "critical", "medium": "medium",
		"low": "low", "info": "info",
		"": "info", "unknown": "info", "0": "info", "INFORMATIONAL": "info",
	}
	for in, want := range cases {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSeverityRankOrdersWorstFirst: critical sorts before every other state
// and unknowns rank last, case-insensitively.
func TestSeverityRankOrdersWorstFirst(t *testing.T) {
	order := []string{"critical", "high", "medium", "low"}
	for i := 1; i < len(order); i++ {
		if severityRank(order[i-1]) >= severityRank(order[i]) {
			t.Errorf("%q does not rank before %q", order[i-1], order[i])
		}
	}
	// info and anything unknown share the last rank.
	if severityRank("info") != severityRank("whatever") || severityRank("info") <= severityRank("low") {
		t.Errorf("info/unknown ranks = %d/%d", severityRank("info"), severityRank("whatever"))
	}
	if severityRank(" HIGH ") != severityRank("high") {
		t.Error("severityRank is case-sensitive")
	}
}

// TestConfidenceFromFloatBoundaries pins each threshold from both sides.
func TestConfidenceFromFloatBoundaries(t *testing.T) {
	cases := map[float64]string{
		1: "high", 0.9: "high", 0.899: "medium", 0.6: "medium",
		0.599: "low", 0: "low", -1: "low",
	}
	for in, want := range cases {
		if got := confidenceFromFloat(in); got != want {
			t.Errorf("confidenceFromFloat(%v) = %q, want %q", in, got, want)
		}
	}
}

// TestCountFindingsBucketsEverySeverity: each finding lands in exactly one
// bucket, unknown and empty severities count as info, and nothing is lost.
func TestCountFindingsBucketsEverySeverity(t *testing.T) {
	in := []certificate.Finding{
		{Severity: "critical"}, {Severity: "HIGH"}, {Severity: "medium"},
		{Severity: "low"}, {Severity: "info"}, {Severity: "weird"}, {Severity: ""},
	}
	want := certificate.Counts{Critical: 1, High: 1, Medium: 1, Low: 1, Info: 3}
	if got := countFindings(in); got != want {
		t.Errorf("countFindings = %+v, want %+v", got, want)
	}
	if got := countFindings(nil); got != (certificate.Counts{}) {
		t.Errorf("countFindings(nil) = %+v", got)
	}
}

// TestNormalizeFindingsDedupesSortsAndFillsIDs: rows are trimmed, missing ids
// are filled positionally, duplicates collapse case-insensitively, and the
// result is ordered by severity then id.
func TestNormalizeFindingsDedupesSortsAndFillsIDs(t *testing.T) {
	in := []certificate.Finding{
		{ID: "b", Severity: "LOW", Title: "  low one  ", URL: "u"},
		{Severity: "critical", Title: "no id"},
		{ID: "B", Severity: "low", Title: "low one", URL: "U"}, // same identity as the first
		{ID: "a", Severity: "info", Title: "info"},
	}
	out := normalizeFindings(in)
	if len(out) != 3 {
		t.Fatalf("got %d rows, want 3: %+v", len(out), out)
	}
	var ids []string
	for _, f := range out {
		ids = append(ids, f.ID)
	}
	if strings.Join(ids, ",") != "FIND-002,b,a" {
		t.Errorf("ids = %v, want severity order [FIND-002 b a]", ids)
	}
	if out[1].Title != "low one" {
		t.Errorf("title = %q, want the trimmed one", out[1].Title)
	}
	if out[0].Severity != "critical" || out[2].Severity != "info" {
		t.Errorf("severities = %q, %q", out[0].Severity, out[2].Severity)
	}
}
