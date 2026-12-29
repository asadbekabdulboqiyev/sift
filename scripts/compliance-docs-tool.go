// compliance-docs-tool renders the regulator-facing mapping documents from
// the single source of truth, internal/compliance, so a control can never be
// renamed in code without its mapping doc following.
//
//	go run scripts/compliance-docs-tool.go          # write the docs
//	go run scripts/compliance-docs-tool.go --check  # fail if they are stale
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
	{"dora", "docs/DORA-MAPPING.md"},
	{"swift-csp", "docs/SWIFT-CSP-MAPPING.md"},
	{"owasp-api-top10", "docs/OWASP-API-TOP10-MAPPING.md"},
	{"iso27001", "docs/ISO27001-MAPPING.md"},
}

// profileMarkers maps a profile to the substring a test name must carry to
// count as its test. A test without any marker exercises the shared mapper and
// is listed under every profile.
var profileMarkers = map[string]string{
	"pci-dss":         "PCI",
	"cbu-uz":          "CBU",
	"dora":            "DORA",
	"swift-csp":       "SWIFT",
	"owasp-api-top10": "OWASP",
	"iso27001":        "ISO",
}

// testNames reads internal/compliance's test files and returns the tests that
// cover this profile: a test naming a profile marker belongs to that profile,
// and the rest exercise the mapper every profile shares.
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
			owned := ""
			for id, marker := range profileMarkers {
				if strings.Contains(upper, marker) {
					owned = id
					break
				}
			}
			if owned == "" || owned == profileID {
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

// crosswalkFile is generated too: one row per technical evidence family, one
// column per profile, so the "which regulation sees which check" table can
// never drift from the YAML registry.
const crosswalkFile = "docs/COMPLIANCE-CROSSWALK.md"

// evidenceIndexFile is embedded by internal/compliance: profile id -> the Go
// tests that prove its mapping. `Sift certificate --v6 --evidence-index`
// emits it next to each signed control row, so a reader can see both what ran
// and the test behind the mapping.
const evidenceIndexFile = "internal/compliance/evidence_index.json"

func renderEvidenceIndex() string {
	idx := map[string][]string{}
	for _, id := range compliance.Supported() {
		idx[id] = testNames(id)
	}
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "compliance-docs: evidence index:", err)
		os.Exit(1)
	}
	return string(raw) + "\n"
}

func renderCrosswalk() string {
	ids := compliance.Supported()
	byPrefix := map[string]map[string][]string{}
	byStage := map[string]map[string][]string{}
	byCWE := map[string]map[string][]string{}
	add := func(m map[string]map[string][]string, key, profile, ctl string) {
		if m[key] == nil {
			m[key] = map[string][]string{}
		}
		m[key][profile] = append(m[key][profile], ctl)
	}
	for _, id := range ids {
		p, _ := compliance.Lookup(id)
		for _, c := range p.Controls {
			for _, pre := range c.Prefixes {
				add(byPrefix, pre, p.ID, c.ID)
			}
			for _, st := range c.Stages {
				add(byStage, st, p.ID, c.ID)
			}
			for _, w := range c.CWEs {
				add(byCWE, "CWE-"+strings.TrimPrefix(strings.ToUpper(w), "CWE-"), p.ID, c.ID)
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Compliance crosswalk\n\n")
	fmt.Fprintf(&b, "Generated from `internal/compliance` by `go run scripts/compliance-docs-tool.go`.\n")
	fmt.Fprintf(&b, "Do not edit by hand: the drift test fails when this file no longer matches the code.\n\n")
	fmt.Fprintf(&b, "Each row is a technical check Sift can emit; the cells are the control ids of\n")
	fmt.Fprintf(&b, "each regulatory profile that map to it (`-` = no control of that profile maps).\n")
	fmt.Fprintf(&b, "A control can be listed under several rows. Per-profile documents:\n")
	docFor := map[string]string{}
	for _, t := range targets {
		docFor[t.profile] = filepath.Base(t.file)
	}
	for i, id := range ids {
		fmt.Fprintf(&b, "[%s](%s)", id, docFor[id])
		if i != len(ids)-1 {
			fmt.Fprintf(&b, " · ")
		}
	}
	fmt.Fprintf(&b, "\n")
	table := func(title, first string, m map[string]map[string][]string, keys []string) {
		fmt.Fprintf(&b, "\n## %s\n\n| %s | %s |\n|---|%s\n", title, first, strings.Join(ids, " | "), strings.Repeat("---|", len(ids)))
		for _, k := range keys {
			cells := make([]string, len(ids))
			for i, id := range ids {
				got := m[k][id]
				if len(got) == 0 {
					cells[i] = "-"
					continue
				}
				cells[i] = strings.Join(got, ", ")
			}
			fmt.Fprintf(&b, "| %s | %s |\n", k, strings.Join(cells, " | "))
		}
	}
	table("By finding ID family", "Finding ID", byPrefix, sortedKeys(byPrefix))
	table("By audit stage", "Audit stage", byStage, sortedKeys(byStage))
	table("By CWE", "CWE", byCWE, sortedCWEs(byCWE))
	fmt.Fprintf(&b, "\n**This is not an audit or a certification.** No assessor, QSA or regulator has\n")
	fmt.Fprintf(&b, "reviewed these mappings; they are the project's own conservative reading of\n")
	fmt.Fprintf(&b, "which control each technical check speaks to.\n")
	return b.String()
}

func sortedKeys(m map[string]map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortedCWEs orders CWE-9 before CWE-16 (numeric, not lexicographic).
func normalizeLF(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

func sortedCWEs(m map[string]map[string][]string) []string {
	keys := sortedKeys(m)
	num := func(k string) int {
		n, _ := strconv.Atoi(strings.TrimPrefix(k, "CWE-"))
		return n
	}
	sort.SliceStable(keys, func(i, j int) bool { return num(keys[i]) < num(keys[j]) })
	return keys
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
			if err != nil || normalizeLF(string(old)) != normalizeLF(doc) {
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
	cw := renderCrosswalk()
	emit := func(file, content string) {
		if check {
			old, err := os.ReadFile(file) // #nosec G304 -- fixed generated paths
			if err != nil || normalizeLF(string(old)) != normalizeLF(content) {
				fmt.Fprintf(os.Stderr, "compliance-docs: %s is stale (run go run scripts/compliance-docs-tool.go)\n", file)
				stale++
			}
			return
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil { // #nosec G306 -- documentation and generated data
			fmt.Fprintln(os.Stderr, "compliance-docs:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", file)
	}
	emit(crosswalkFile, cw)
	emit(evidenceIndexFile, renderEvidenceIndex())
	if stale > 0 {
		os.Exit(1)
	}
}
