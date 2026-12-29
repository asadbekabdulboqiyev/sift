package sarifexport

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type Finding struct {
	RuleID      string
	Severity    string
	Title       string
	Description string
	Remediation string
	Location    string
}

type Document struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri,omitempty"`
	Version        string `json:"version,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

type Rule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name,omitempty"`
	ShortDescription Message           `json:"shortDescription,omitempty"`
	FullDescription  Message           `json:"fullDescription,omitempty"`
	Help             Message           `json:"help,omitempty"`
	DefaultConfig    *RuleConfig       `json:"defaultConfiguration,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type RuleConfig struct {
	Level string `json:"level"`
}

type Message struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine,omitempty"`
}

func Build(toolName, toolVersion string, findings []Finding) *Document {
	doc := &Document{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
	}
	run := Run{Tool: Tool{Driver: Driver{Name: toolName, InformationURI: "https://github.com/asadbekabdulboqiyev/sift", Version: toolVersion}}}
	seen := map[string]bool{}
	for _, f := range findings {
		id := f.RuleID
		if strings.TrimSpace(id) == "" {
			id = "SIFT.FINDING"
		}
		level := toLevel(f.Severity)
		if !seen[id] {
			seen[id] = true
			r := Rule{ID: id, Name: id, ShortDescription: Message{Text: f.Title}, FullDescription: Message{Text: f.Description}, Help: Message{Text: f.Remediation}, DefaultConfig: &RuleConfig{Level: level}}
			if r.ShortDescription.Text == "" {
				r.ShortDescription.Text = id
			}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, r)
		}
		msg := f.Title
		if f.Description != "" && f.Description != f.Title {
			msg = fmt.Sprintf("%s — %s", f.Title, f.Description)
		}
		if msg == "" {
			msg = id
		}
		res := Result{RuleID: id, Level: level, Message: Message{Text: msg}}
		loc := f.Location
		if loc == "" {
			loc = "target"
		}
		res.Locations = []Location{{PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: loc}}}}
		run.Results = append(run.Results, res)
	}
	if run.Results == nil {
		run.Results = []Result{}
	}
	if run.Tool.Driver.Rules == nil {
		run.Tool.Driver.Rules = []Rule{}
	}
	doc.Runs = []Run{run}
	return doc
}

func toLevel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "error":
		return "error"
	case "medium", "moderate", "warning":
		return "warning"
	default:
		return "note"
	}
}

func WriteFile(path string, doc *Document) error {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

func MarkdownSummary(findings []Finding, sarifPath string) string {
	var b strings.Builder
	b.WriteString("## Sift Security Scan\n\n")
	b.WriteString("| Severity | Rule | Finding | Location |\n|---|---|---|---|\n")
	if len(findings) == 0 {
		b.WriteString("| info | - | No findings | - |\n")
	} else {
		for _, f := range findings {
			loc := f.Location
			if loc == "" {
				loc = "-"
			}
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", esc(f.Severity), esc(f.RuleID), esc(f.Title), esc(loc)))
		}
	}
	b.WriteString("\n")
	b.WriteString(fmt.Sprintf("_Generated %s · Sealed by Sift (Open-Core)_\n", time.Now().UTC().Format(time.RFC3339)))
	if sarifPath != "" {
		b.WriteString(fmt.Sprintf("\nSARIF: `%s`\n", sarifPath))
	}
	return b.String()
}

func esc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
