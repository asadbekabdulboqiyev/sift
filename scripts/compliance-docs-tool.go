// compliance-docs-tool renders the regulator-facing mapping documents from
// the single source of truth, internal/compliance, so a control can never be
// renamed in code without its mapping doc following.
//
//	go run scripts/compliance-docs-tool.go          # write the docs
//	go run scripts/compliance-docs-tool.go --check  # fail if they are stale
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/compliance"
)

type target struct {
	profile string
	file    string
}

var targets = []target{
	{"pci-dss", "docs/PCI-DSS-4.0-MAPPING.md"},
	{"cbu-uz", "docs/CBU-UZ-MAPPING.md"},
}

// testNames reads internal/compliance's test files and returns the tests that
// cover this profile: a test naming PCI belongs to pci-dss, one naming CBU to
// cbu-uz, and the rest exercise the mapper both share.
func testNames(profileID string) []string {
	files, _ := filepath.Glob("internal/compliance/*_test.go")
	re := regexp.MustCompile(`func (Test\w+)\(`)
	seen := map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- fixed glob under the module
		if err != nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			name := m[1]
			upper := strings.ToUpper(name)
			switch {
			case strings.Contains(upper, "PCI"):
				if profileID == "pci-dss" {
					seen[name] = true
				}
			case strings.Contains(upper, "CBU"):
				if profileID == "cbu-uz" {
					seen[name] = true
				}
			default:
				seen[name] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func evidenceCell(c compliance.Control) string {
	var parts []string
	if len(c.CWEs) > 0 {
		w := make([]string, len(c.CWEs))
		for i, v := range c.CWEs {
			w[i] = "CWE-" + strings.TrimPrefix(strings.ToUpper(v), "CWE-")
		}
		parts = append(parts, "finding "+strings.Join(w, ", "))
	}
	if len(c.Prefixes) > 0 {
		parts = append(parts, "finding ID "+strings.Join(c.Prefixes, ", "))
	}
	if len(c.Stages) > 0 {
		parts = append(parts, "audit stage "+strings.Join(c.Stages, ", "))
	}
	if len(parts) == 0 {
		return "deployment evidence only - no audit stage can prove it"
	}
	return strings.Join(parts, " · ")
}

func render(profileID string) (string, error) {
	p, ok := compliance.Lookup(profileID)
	if !ok {
		return "", fmt.Errorf("unknown profile %q", profileID)
	}
	tests := testNames(profileID)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s mapping\n\n", p.Name)
	fmt.Fprintf(&b, "Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.\n")
	fmt.Fprintf(&b, "Do not edit by hand: the drift test fails when this file no longer matches the code.\n\n")
	fmt.Fprintf(&b, "**This is not an audit or a certification.** No assessor, QSA or regulator has\n")
	fmt.Fprintf(&b, "reviewed these mappings. A control is PASS only when the audit stage that\n")
	fmt.Fprintf(&b, "evidences it actually ran and produced no matching finding; FAIL when a finding\n")
	fmt.Fprintf(&b, "matches; NOT_TESTED otherwise. Nothing is upgraded to a pass on the absence of\n")
	fmt.Fprintf(&b, "evidence, and informational findings never fail a control.\n\n")
	fmt.Fprintf(&b, "| Requirement | Control | Sift evidence | Test that proves it |\n")
	fmt.Fprintf(&b, "|---|---|---|---|\n")
	for _, c := range p.Controls {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.ID, c.Title, evidenceCell(c), strings.Join(tests, ", "))
	}
	fmt.Fprintf(&b, "\nThe matrix a regulator reads is the signed `institutional.compliance_matrix`\n")
	fmt.Fprintf(&b, "of an ss-cert/v6 certificate: each row carries its status and the evidence\n")
	fmt.Fprintf(&b, "that produced it (`Sift audit --compliance-profile %s`).\n", p.ID)
	return b.String(), nil
}

func main() {
	check := len(os.Args) > 1 && os.Args[1] == "--check"
	stale := 0
	for _, t := range targets {
		doc, err := render(t.profile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "compliance-docs:", err)
			os.Exit(1)
		}
		if check {
			old, err := os.ReadFile(t.file) // #nosec G304 -- fixed docs path
			if err != nil || string(old) != doc {
				fmt.Fprintf(os.Stderr, "compliance-docs: %s is stale (run go run scripts/compliance-docs-tool.go)\n", t.file)
				stale++
			}
			continue
		}
		if err := os.WriteFile(t.file, []byte(doc), 0o644); err != nil { // #nosec G306 -- documentation
			fmt.Fprintln(os.Stderr, "compliance-docs:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", t.file)
	}
	if stale > 0 {
		os.Exit(1)
	}
}
