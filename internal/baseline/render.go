package baseline

// render.go — human-readable verdict output.
//
// ANSI colour is emitted only on a real terminal (and never when NO_COLOR is
// set), so CI logs and tests stay plain text.

import (
	"fmt"
	"os"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/cliux"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

// RenderVerdict formats a verdict as a compact terminal report: every metric
// with its baseline value, current value, delta, limit and status.
func RenderVerdict(v Verdict) string {
	color := cliux.IsColorable(os.Stdout)
	var b strings.Builder
	sep := strings.Repeat("═", 84)
	line := strings.Repeat("─", 84)

	b.WriteString("\n" + paint(sep, ansiCyan, color) + "\n")
	name := v.Baseline.Name
	if name == "" {
		name = "baseline"
	}
	current := v.Current.Name
	if current == "" {
		current = "current"
	}
	fmt.Fprintf(&b, "  %s: %s -> %s\n", paint("BASELINE & DRIFT", ansiBold, color), name, current)
	digest := ShortDigest(v.Baseline.ReportDigest)
	if digest == "" {
		digest = "unverified"
	}
	fmt.Fprintf(&b, "  digest=%s  signature=%s\n", digest, signatureLabel(v, color))
	b.WriteString(paint(sep, ansiCyan, color) + "\n")

	if len(v.Metrics) > 0 {
		fmt.Fprintf(&b, "  %-18s %-16s %-16s %-14s %-26s %s\n",
			"Metric", "Baseline", "Current", "Change", "Limit", "Status")
		b.WriteString("  " + line + "\n")
		for _, m := range v.Metrics {
			fmt.Fprintf(&b, "  %-18s %-16s %-16s %-14s %-26s %s\n",
				m.Name, m.Baseline, m.Current, m.Change, m.Limit, statusLabel(m.Status, color))
		}
		b.WriteString("  " + line + "\n")
	}

	if v.Thresholds.MaxSeverityRegression > 0 && !v.Baseline.SecurityAvailable {
		fmt.Fprintf(&b, "  note: security findings are absent from the report schema; increase limit %d skipped\n",
			v.Thresholds.MaxSeverityRegression)
	}

	if len(v.Reasons) > 0 {
		b.WriteString("  Reasons:\n")
		for _, reason := range v.Reasons {
			fmt.Fprintf(&b, "    - %s\n", reason)
		}
	}

	fmt.Fprintf(&b, "  %s: %s\n", paint("VERDICT", ansiBold, color), statusLabel(v.Status, color))
	b.WriteString(paint(sep, ansiCyan, color) + "\n")
	return b.String()
}

func statusLabel(status string, color bool) string {
	switch status {
	case StatusPass:
		return paint(status, ansiGreen, color)
	case StatusWarn, "N/A":
		return paint(status, ansiYellow, color)
	case StatusFail:
		return paint(status+" (CI gate)", ansiRed, color)
	default:
		return status
	}
}

func signatureLabel(v Verdict, color bool) string {
	if v.SignatureLabel != "" {
		if v.SignatureLabel == LabelInvalid || v.SignatureLabel == LabelMalformed {
			return paint(v.SignatureLabel, ansiRed, color)
		}
		if v.SignatureLabel == LabelNotChecked {
			return paint(v.SignatureLabel, ansiYellow, color)
		}
		return v.SignatureLabel
	}
	if !v.Signed {
		return paint(LabelInvalid, ansiRed, color)
	}
	key := v.SignerKey
	if len(key) > 12 {
		key = key[:12] + "..."
	}
	return paint("verified (Ed25519 "+key+")", ansiGreen, color)
}

func paint(s, ansi string, enabled bool) string {
	if !enabled {
		return s
	}
	return ansi + s + ansiReset
}
