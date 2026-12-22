// Package compliance maps the findings of a Sift audit onto the control ids
// of a regulatory profile, so one audit renders a certificate-ready matrix.
//
// Profiles are embedded YAML files (profiles/*.yaml): adding a framework is a
// data change, not a Go change. The mapping is deliberately conservative: a
// control is PASS only when the audit stage that evidences it actually ran and
// produced no matching finding, FAIL when a finding matches, and NOT_TESTED
// otherwise. Nothing is upgraded to a pass on the absence of evidence.
package compliance

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// Control is one regulatory requirement and the audit evidence that speaks
// to it.
type Control struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	CWEs     []string `yaml:"cwes,omitempty"`     // Finding.CWE values, with or without the "CWE-" prefix
	Prefixes []string `yaml:"prefixes,omitempty"` // Finding.ID prefixes, e.g. "GQL-"
	Stages   []string `yaml:"stages,omitempty"`   // audit stages whose clean run evidences a pass
}

// Profile is one regulatory framework: a stable id for the CLI and the
// framework name written into the signed matrix.
type Profile struct {
	ID       string    `yaml:"id"`
	Name     string    `yaml:"name"`
	Controls []Control `yaml:"controls"`
}

// profileFS embeds the framework definitions: adding a standard is a new YAML
// file, not a Go change.
//
//go:embed profiles/*.yaml
var profileFS embed.FS

// profiles is the registry. Ids are lowercase CLI tokens; names are the exact
// strings a certificate carries.
var profiles = loadProfiles()

// loadProfiles parses every embedded profile once at start-up. A malformed
// embedded file is a programming error, not a runtime condition, so it panics
// (the same contract as mustCompile-style regexp tables): TestProfilesLoad
// catches it in CI before a binary is ever built.
func loadProfiles() map[string]Profile {
	entries, err := fs.ReadDir(profileFS, "profiles")
	if err != nil {
		panic("compliance: embedded profiles unreadable: " + err.Error())
	}
	out := make(map[string]Profile, len(entries))
	for _, e := range entries {
		raw, err := profileFS.ReadFile("profiles/" + e.Name())
		if err != nil {
			panic("compliance: read " + e.Name() + ": " + err.Error())
		}
		var p Profile
		if err := yaml.Unmarshal(raw, &p); err != nil {
			panic("compliance: parse " + e.Name() + ": " + err.Error())
		}
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" || len(p.Controls) == 0 {
			panic("compliance: " + e.Name() + " needs an id, a name and at least one control")
		}
		if _, dup := out[p.ID]; dup {
			panic("compliance: duplicate profile id " + p.ID)
		}
		for _, c := range p.Controls {
			if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Title) == "" {
				panic("compliance: " + e.Name() + " has a control without id or title")
			}
		}
		out[p.ID] = p
	}
	return out
}

// Supported lists the profile ids in sorted order.
func Supported() []string {
	out := make([]string, 0, len(profiles))
	for id := range profiles {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the profile for a CLI token (case-insensitive).
func Lookup(id string) (Profile, bool) {
	p, ok := profiles[strings.ToLower(strings.TrimSpace(id))]
	return p, ok
}

// ParseList splits a comma-separated --compliance-profile value into profile
// ids: trimmed, lowercased, blanks and repeats dropped, order preserved.
func ParseList(v string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		id := strings.ToLower(strings.TrimSpace(part))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// MapMany renders several profiles into one matrix, in the order given.
// Rows keep their own Framework name, so a single signed certificate can
// cover several standards at once. It returns an error for any unknown
// profile, never a silent partial matrix.
func MapMany(profileIDs []string, findings []certificate.Finding, stages []string) ([]certificate.ControlStatus, error) {
	var out []certificate.ControlStatus
	seen := map[string]bool{}
	for _, id := range profileIDs {
		key := strings.ToLower(strings.TrimSpace(id))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		rows, err := Map(key, findings, stages)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// Map renders the profile's matrix from the audit's findings and the stages
// that actually ran. It returns an error for an unknown profile, never a
// silent empty matrix.
func Map(profileID string, findings []certificate.Finding, stages []string) ([]certificate.ControlStatus, error) {
	p, ok := Lookup(profileID)
	if !ok {
		return nil, fmt.Errorf("unknown compliance profile %q (supported: %s)", profileID, strings.Join(Supported(), ", "))
	}
	ran := make(map[string]bool, len(stages))
	for _, s := range stages {
		ran[strings.ToLower(strings.TrimSpace(s))] = true
	}
	rows := make([]certificate.ControlStatus, 0, len(p.Controls))
	for _, c := range p.Controls {
		matched := matchFindings(c, findings)
		row := certificate.ControlStatus{Framework: p.Name, ID: c.ID, Title: c.Title}
		switch {
		case len(matched) > 0:
			row.Status = "FAIL"
			row.Evidence = evidence(matched)
		case len(c.Stages) > 0 && allRan(c.Stages, ran):
			row.Status = "PASS"
			row.Evidence = "no finding from stage(s) " + strings.Join(c.Stages, ", ")
		default:
			row.Status = "NOT_TESTED"
			if len(c.Stages) > 0 {
				row.Evidence = "stage(s) did not run: " + strings.Join(missing(c.Stages, ran), ", ")
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// matchFindings returns the findings that speak to a control, in input order.
// Informational findings never fail a control; everything else does.
func matchFindings(c Control, findings []certificate.Finding) []certificate.Finding {
	var out []certificate.Finding
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Severity), "info") {
			continue
		}
		if matchesCWE(c.CWEs, f.CWE) || matchesPrefix(c.Prefixes, f.ID) {
			out = append(out, f)
		}
	}
	return out
}

func matchesCWE(want []string, got string) bool {
	if len(want) == 0 {
		return false
	}
	g := strings.TrimSpace(got)
	if g == "" {
		return false
	}
	g = strings.TrimPrefix(strings.ToUpper(g), "CWE-")
	for _, w := range want {
		if strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(w)), "CWE-") == g {
			return true
		}
	}
	return false
}

func matchesPrefix(want []string, id string) bool {
	up := strings.ToUpper(strings.TrimSpace(id))
	for _, p := range want {
		if strings.HasPrefix(up, strings.ToUpper(p)) {
			return true
		}
	}
	return false
}

func allRan(stages []string, ran map[string]bool) bool {
	for _, s := range stages {
		if !ran[strings.ToLower(s)] {
			return false
		}
	}
	return true
}

func missing(stages []string, ran map[string]bool) []string {
	var out []string
	for _, s := range stages {
		if !ran[strings.ToLower(s)] {
			out = append(out, s)
		}
	}
	return out
}

// evidence lists the matched findings deterministically, capped so one noisy
// control cannot bloat the signed matrix.
func evidence(findings []certificate.Finding) string {
	const max = 5
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "UNKNOWN"
		}
		parts = append(parts, f.ID+" ("+sev+")")
	}
	sort.Strings(parts)
	if len(parts) > max {
		parts = append(parts[:max], fmt.Sprintf("+%d more", len(parts)-max))
	}
	return strings.Join(parts, "; ")
}
