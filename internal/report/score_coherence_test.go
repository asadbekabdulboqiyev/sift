package report

import (
	"strings"
	"testing"
)

// TestScoreForFindingsFloor pins audit P1 semantics: tested-with-findings
// never scores literal 0 (which read as "no risk" next to Grade F), while
// the severity-keyed verdict ladder is deliberate (a single critical must
// alarm regardless of the numeric score) and is pinned here as contract,
// not treated as incoherence to be "fixed" by hiding criticals.
func TestScoreForFindingsFloor(t *testing.T) {
	if got := ScoreForFindings(0, 0, 0, 0); got != 100 {
		t.Fatalf("clean findings score = %d, want 100", got)
	}
	// Penalty saturation: 7 HIGH = 105 points (the original incident).
	if got := ScoreForFindings(0, 7, 0, 0); got != 1 {
		t.Fatalf("saturated penalty score = %d, want floor 1 (never literal 0 with findings)", got)
	}
	if got := ScoreForFindings(4, 0, 0, 0); got != 1 {
		t.Fatalf("4x critical score = %d, want floor 1", got)
	}
}

func TestScoreGradeVerdictCoherence(t *testing.T) {
	gradeRank := func(g string) int {
		for i, x := range []string{"A", "B", "C+", "C", "D", "F"} {
			if x == g {
				return i
			}
		}
		return 99
	}
	for crit := 0; crit <= 2; crit++ {
		for high := 0; high <= 3; high++ {
			for med := 0; med <= 2; med++ {
				for low := 0; low <= 2; low++ {
					score := ScoreForFindings(crit, high, med, low)
					grade := GradeForScore(score)
					verdict := VerdictFor(crit, high, med, low)
					findings := crit + high + med + low

					if findings > 0 && score < 1 {
						t.Errorf("findings=%d score=%d: literal 0 with findings present", findings, score)
					}
					if findings == 0 && (score != 100 || grade != "A" || verdict != "CLEAN -- No significant issues found") {
						t.Errorf("clean: score=%d grade=%s verdict=%q, want 100/A/CLEAN", score, grade, verdict)
					}
					// Deliberate contract: verdict keys on max severity.
					if crit > 0 && !strings.HasPrefix(verdict, "CRITICAL RISK") {
						t.Errorf("crit=%d verdict=%q, want CRITICAL RISK", crit, verdict)
					}
					if crit == 0 && high > 0 && !strings.HasPrefix(verdict, "HIGH RISK") {
						t.Errorf("high=%d verdict=%q, want HIGH RISK", high, verdict)
					}
					// Grade never improves as findings accumulate:
					// adding one high must not raise the letter.
					if high > 0 {
						better := GradeForScore(ScoreForFindings(crit, high-1, med, low))
						if gradeRank(grade) < gradeRank(better) {
							t.Errorf("grade improved with more findings: crit=%d high=%d med=%d low=%d grade=%s vs %s without last high", crit, high, med, low, grade, better)
						}
					}
				}
			}
		}
	}
}
