// Package compliance maps the findings of a Sift audit onto the control ids
// of a regulatory profile, so one audit renders a certificate-ready matrix.
//
// The mapping is deliberately conservative: a control is PASS only when the
// audit stage that evidences it actually ran and produced no matching finding,
// FAIL when a finding matches, and NOT_TESTED otherwise. Nothing is upgraded
// to a pass on the absence of evidence.
package compliance

import (
	"fmt"
	"sort"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/certificate"
)

// Control is one regulatory requirement and the audit evidence that speaks
// to it.
type Control struct {
	ID       string
	Title    string
	CWEs     []string // Finding.CWE values, with or without the "CWE-" prefix
	Prefixes []string // Finding.ID prefixes, e.g. "GQL-"
	Stages   []string // audit stages whose clean run evidences a pass
}

// Profile is one regulatory framework: a stable id for the CLI and the
// framework name written into the signed matrix.
type Profile struct {
	ID       string
	Name     string
	Controls []Control
}

// profiles is the registry. Ids are lowercase CLI tokens; names are the exact
// strings a certificate carries.
var profiles = map[string]Profile{
	"pci-dss": {
		ID:   "pci-dss",
		Name: "PCI-DSS v4.0",
		Controls: []Control{
			{
				ID:       "3.4.1",
				Title:    "PAN is masked when displayed",
				Prefixes: []string{"DLP-"},
				Stages:   []string{"dlp"},
			},
			{
				ID:       "6.2.4",
				Title:    "Secure coding: injection and deserialization",
				CWEs:     []string{"74", "77", "78", "79", "89", "94", "502", "611"},
				Prefixes: []string{"GQL-", "WS-"},
				Stages:   []string{"graphql"},
			},
			{
				ID:       "6.4.1",
				Title:    "Public-facing web applications: SSRF and request forgery",
				CWEs:     []string{"346", "918"},
				Prefixes: []string{"SURFACE-SSRF-"},
				Stages:   []string{"graphql"},
			},
			{
				ID:       "6.4.2",
				Title:    "Automated technical solution (WAF) and anti-automation",
				CWEs:     []string{"307", "400"},
				Prefixes: []string{"LOAD-"},
				Stages:   []string{"load"},
			},
			{
				ID:       "7.2.1",
				Title:    "Least privilege: access control is enforced",
				CWEs:     []string{"269", "284", "639"},
				Prefixes: []string{"BOLA-"},
				Stages:   []string{"bola"},
			},
			{
				ID:       "8.3.6",
				Title:    "Authentication: password and session controls",
				CWEs:     []string{"521", "614", "1004"},
				Prefixes: []string{"SURFACE-COOKIE-"},
				Stages:   []string{"dlp"},
			},
			{
				ID:     "11.3.1",
				Title:  "Vulnerability scanning from adversary emulation",
				Stages: []string{"bas"},
			},
			{
				ID:     "11.4.1",
				Title:  "Penetration testing of the application",
				Stages: []string{"bas", "bola", "graphql", "dlp"},
			},
		},
	},
	"cbu-uz": {
		ID:   "cbu-uz",
		Name: "O'RQ-547 / CBU-UZ",
		Controls: []Control{
			{
				ID:    "Art. 7-9",
				Title: "Cross-border transfer and data localization",
				// No audit stage proves where data is stored: the deployment does.
			},
			{
				ID:    "Art. 12-13",
				Title: "Subject rights and retention",
				// No retention policy is encoded in the software.
			},
			{
				ID:       "Art. 15",
				Title:    "Identity and access of personal-data system users",
				CWEs:     []string{"269", "284", "639"},
				Prefixes: []string{"BOLA-"},
				Stages:   []string{"bola"},
			},
			{
				ID:       "Art. 16",
				Title:    "Protection measures: masking, injection, transport, sessions",
				CWEs:     []string{"74", "79", "89", "94", "200", "319", "326", "327", "346", "400", "502", "611", "918", "1004"},
				Prefixes: []string{"DLP-", "GQL-", "WS-", "BOLA-", "SURFACE-", "LOAD-"},
				Stages:   []string{"bola", "graphql", "dlp"},
			},
			{
				ID:     "Art. 20-22",
				Title:  "Audit trail and accountability of processing",
				Stages: []string{"bas"},
			},
			{
				ID:       "CBU cardholder data",
				Title:    "Cardholder-data protection (sector rules, assessed with PCI DSS)",
				Prefixes: []string{"DLP-"},
				Stages:   []string{"dlp"},
			},
		},
	},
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
