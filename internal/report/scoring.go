package report

// scoring.go — the one place a pentest result becomes a number, a letter and a
// sentence.
//
// These three ladders used to be written twice: once in cmd_pentest_report.go
// for the shell, once in internal/dashboard/pentest_certificate.go for the
// browser. They drifted, and the drift was not cosmetic — the dashboard said
// "CLEAN -- No significant issues found" on a scan that had found a critical
// exposure, because only one of the two copies had ever been taught to look at
// the merged finding list. A shared source of truth is the only way the two
// entry points cannot disagree about the same scan again.

import "fmt"

// Severity weights. A critical finding costs 25 points, a high 15, a medium 8
// and a low 3. They are deliberately harsh: this tool exists to stop an
// operator shipping a critical exposure, so the score must move when one is
// found.
const (
	PenaltyCritical = 25
	PenaltyHigh     = 15
	PenaltyMedium   = 8
	PenaltyLow      = 3
)

// ScoreForFindings is the findings-only security score (higher is better,
// 100 = clean). It is the single definition both entry points compose
// from: the CLI uses it directly, the dashboard multiplies it by coverage.
//
// Floor semantics (audit P1, 2026-12-08): a run that tested something and
// found defects never scores literal 0. Penalty saturation (e.g. 7 HIGH
// findings = 105 points, capped at 100) used to collapse to "0/100" —
// which reads as "no risk" next to a Grade F and a HIGH RISK verdict.
// The floor of 1 preserves the information that evidence was gathered
// and defects exist, while staying in the F band the grade ladder
// already assigns. A genuine 0 is reserved for "nothing was tested"
// (dashboard coverage path), where 0 means no evidence either way.
func ScoreForFindings(critical, high, medium, low int) int {
	score := 100 - FindingPenalty(critical, high, medium, low)
	if score <= 0 {
		if critical+high+medium+low > 0 {
			return 1
		}
		return 0
	}
	return score
}

// FindingPenalty is the total score cost of the findings, capped at 100 so a
// long list of low findings cannot drag the arithmetic below zero.
func FindingPenalty(critical, high, medium, low int) int {
	penalty := critical*PenaltyCritical + high*PenaltyHigh + medium*PenaltyMedium + low*PenaltyLow
	if penalty < 0 {
		return 0
	}
	if penalty > 100 {
		return 100
	}
	return penalty
}

// GradeForScore maps a 0-100 score onto the letter grade a report shows.
//
// This is the ONLY higher-is-better grade ladder in the tool. The CLI pentest
// report, the dashboard pentest view, the dashboard OWASP view, the scanner's
// OWASP checker and the vulnerability scanner all call this function; none of
// them may keep a local switch. Six bands, not five: C+ exists so a result that
// fixed some of what a previous run found can be told apart from one that fixed
// none of it. Consequently 69 is a C on every one of those paths, and 70 is C+.
//
// The CVE scanner deliberately does NOT use this ladder: its number counts
// known CVEs (higher is worse), so it uses the separate SeverityGrade scale.
func GradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C+"
	case score >= 60:
		return "C"
	case score >= 50:
		return "D"
	default:
		return "F"
	}
}

// VerdictFor is the one-sentence judgement printed above the findings.
//
// It keys on the highest severity present, not on the score: a scan that
// covered four of ten categories can score 60 while holding a critical
// exposure, and the sentence must say CRITICAL, not "medium risk".
func VerdictFor(critical, high, medium, low int) string {
	switch {
	case critical > 0:
		return "CRITICAL RISK -- Immediate remediation required"
	case high > 0:
		return "HIGH RISK -- Urgent remediation recommended"
	case medium > 0:
		return "MEDIUM RISK -- Remediation recommended"
	case low > 0:
		return "LOW RISK -- Minor issues found"
	default:
		return "CLEAN -- No significant issues found"
	}
}

// ScoreBreakdown explains a dashboard score in one line, so the reader can see
// where the number came from instead of being asked to trust it. The CLI's
// report has no equivalent line because its coverage is always complete.
func ScoreBreakdown(score, coverage int, passed, total, untested, penalty, findings int, grade string) string {
	return fmt.Sprintf(
		"Score %d/100 = %d coverage points (%d of %d categories passed, %d not tested) "+
			"× %d/100 finding factor (%d finding(s), −%d points) → grade %s.",
		score, coverage, passed, total, untested, 100-penalty, findings, penalty, grade)
}
