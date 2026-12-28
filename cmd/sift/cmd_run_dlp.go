// cmd_run_dlp.go - sampled response DLP for `Sift run`.
//
// The engine hands a bounded 8KB sample of one in every hundred responses to
// the watch (see engine.RunOptions.ResponseDLP), so enabling this never
// changes the per-request allocation profile of the pooled hot path. The
// watch keeps masked evidence only; a leak becomes a failing SLA entry, which
// the existing SLA gate turns into exit code 2.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/asadbekabdulboqiyev/sift/internal/report"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/bankdlp"
)

// dlpRequested decides whether a run inspects response bodies for
// cardholder/PII leaks. An explicit --test-dlp wins either way; otherwise
// inspection is on for banking dashboard runs (the institutional posture) and
// off for raw CLI benchmarks. `sift audit` enables it in its load stage.
func dlpRequested(o *runOptions) bool {
	if o == nil {
		return false
	}
	explicit := false
	if o.fs != nil {
		o.fs.Visit(func(f *flag.Flag) {
			if f.Name == "test-dlp" {
				explicit = true
			}
		})
	}
	if explicit {
		return o.testDLP
	}
	return o.testDLP || (o.mode == "dashboard" && o.dashMode == "banking")
}

// dlpSLA turns accumulated watch evidence into a failing SLA entry and prints
// the redacted evidence. It reports whether a leak was found.
func dlpSLA(r *report.Report, w *bankdlp.Watch) bool {
	if w == nil || !w.HasLeaks() {
		return false
	}
	for _, line := range w.Evidence() {
		fmt.Fprintln(os.Stderr, line)
	}
	r.SLA = append(r.SLA, report.SLAResult{
		Metric: "DLP cardholder/PII leak",
		Target: "no PAN/PINFL/IBAN in any response",
		Actual: w.Summary(),
		Pass:   false,
		Fix:    "Mask/redact PAN/PINFL/IBAN in API responses; never return raw cardholder data; restrict sensitive fields by role and add DLP checks in CI.",
	})
	return true
}

// dlpCleanNote reports the sampled coverage of a clean run, so a green DLP
// verdict states how much it actually saw.
func dlpCleanNote(w *bankdlp.Watch) {
	if w == nil || w.HasLeaks() {
		return
	}
	fmt.Fprintf(os.Stderr, "DLP: %d sampled response(s) inspected, no cardholder/PII leaks.\n", w.Samples())
}
