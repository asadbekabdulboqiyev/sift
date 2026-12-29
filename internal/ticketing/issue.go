package ticketing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type IssueStatus string

const (
	StatusOpen       IssueStatus = "open"
	StatusTriaged    IssueStatus = "triaged"
	StatusInProgress IssueStatus = "in_progress"
	StatusResolved   IssueStatus = "resolved"
	StatusClosed     IssueStatus = "closed"
	StatusWontfix    IssueStatus = "wontfix"
)

func ParseIssueStatus(s string) (IssueStatus, error) {
	switch IssueStatus(strings.ToLower(strings.TrimSpace(s))) {
	case StatusOpen, StatusTriaged, StatusInProgress, StatusResolved, StatusClosed, StatusWontfix:
		return IssueStatus(strings.ToLower(strings.TrimSpace(s))), nil
	default:
		return "", fmt.Errorf("ticketing: invalid status %q", s)
	}
}

// IssueTicket is the unified local issue-ticket record.
type IssueTicket struct {
	ID          string       `json:"id"`
	Provider    string       `json:"provider"` // local|jira|gitlab|github
	ExternalID  string       `json:"external_id,omitempty"`
	ExternalKey string       `json:"external_key,omitempty"`
	ExternalURL string       `json:"external_url,omitempty"`
	Title       string       `json:"title"`
	Description string       `json:"description,omitempty"`
	Severity    string       `json:"severity"`
	Category    string       `json:"category,omitempty"`
	Status      IssueStatus  `json:"status"`
	Target      string       `json:"target,omitempty"`
	FindingIDs  []string     `json:"finding_ids,omitempty"`
	Evidence    Evidence     `json:"evidence,omitempty"`
	Assignee    string       `json:"assignee,omitempty"`
	Labels      []string     `json:"labels,omitempty"`
	SeenCount   int          `json:"seen_count"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
	CreatedBy   string       `json:"created_by,omitempty"`
	Source      string       `json:"source,omitempty"`
	Fingerprint string       `json:"fingerprint"`
	Audit       []AuditEntry `json:"audit,omitempty"`
}

type Evidence struct {
	ReportPath     string `json:"report_path,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	Snippet        string `json:"snippet,omitempty"`
}

type AuditEntry struct {
	At      time.Time `json:"at"`
	Action  string    `json:"action"`
	Details string    `json:"details,omitempty"`
}

// NormalizeTarget normalizes URL/host for deterministic fingerprinting.
func NormalizeTarget(target string) string {
	t := strings.TrimSpace(strings.ToLower(target))
	t = strings.TrimSuffix(t, "/")
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimPrefix(t, "http://")
	return t
}

func normalizePart(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func severityClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info", "informational":
		v := strings.ToLower(strings.TrimSpace(s))
		if v == "informational" {
			return "info"
		}
		return v
	default:
		return "unknown"
	}
}

func SeverityRank(s string) int { return severityRank(s) }

func SeverityRankKnown(s string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4, true
	case "high":
		return 3, true
	case "medium":
		return 2, true
	case "low":
		return 1, true
	case "info", "informational":
		return 0, true
	default:
		return 0, false
	}
}

func ValidateSeverity(s string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case "critical", "high", "medium", "low", "info", "informational":
		if v == "informational" {
			v = "info"
		}
		return v, nil
	default:
		return "", fmt.Errorf("ticketing: invalid severity %q (expected info|low|medium|high|critical)", s)
	}
}

// Fingerprint computes deterministic dedupe fingerprint.
func Fingerprint(target, ruleID, endpoint, parameter, severity string) string {
	raw := strings.Join([]string{
		NormalizeTarget(target),
		normalizePart(ruleID),
		normalizePart(endpoint),
		normalizePart(parameter),
		severityClass(severity),
	}, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

var secretValueRe = regexp.MustCompile(`(?i)\b(authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|proxy-authorization)\b\s*[:=]\s*([^\r\n,;]+)`)
var bearerInlineRe = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`)

func RedactSensitive(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	out := s
	out = secretValueRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := regexp.MustCompile(`\s*[:=]\s*`).Split(m, 2)
		if len(parts) != 2 {
			return "[redacted]"
		}
		name := strings.TrimSpace(parts[0])
		return name + ": [redacted]"
	})
	out = bearerInlineRe.ReplaceAllString(out, "Bearer [redacted]")
	out = SanitizePoC(out) // reuse existing redaction for keys/passwords/jwt
	return out
}

func RedactHeaders(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lk := strings.ToLower(strings.TrimSpace(k))
		v := h[k]
		switch lk {
		case "authorization", "cookie", "set-cookie", "x-api-key", "api-key", "proxy-authorization", "x-auth-token":
			out[k] = "[redacted]"
		default:
			out[k] = RedactSensitive(v)
		}
	}
	return out
}

// FindingForTicket is normalized finding input.
type FindingForTicket struct {
	FindingID   string            `json:"id"`
	RuleID      string            `json:"rule_id"`
	Title       string            `json:"title"`
	Severity    string            `json:"severity"`
	Category    string            `json:"category"`
	Target      string            `json:"target"`
	Endpoint    string            `json:"endpoint"`
	Parameter   string            `json:"parameter"`
	Description string            `json:"description"`
	Remediation string            `json:"remediation"`
	Evidence    string            `json:"evidence"`
	Headers     map[string]string `json:"headers"`
}

func (f FindingForTicket) Fingerprint() string {
	rule := f.RuleID
	if rule == "" {
		rule = f.FindingID
	}
	if rule == "" {
		rule = f.Title
	}
	endpoint := f.Endpoint
	if endpoint == "" {
		endpoint = f.Target
	}
	return Fingerprint(f.Target, rule, endpoint, f.Parameter, f.Severity)
}

func (f FindingForTicket) ToIssue(source, reportPath, artifactSHA string, now time.Time) IssueTicket {
	title := strings.TrimSpace(f.Title)
	if title == "" {
		title = strings.TrimSpace(f.RuleID)
	}
	if title == "" {
		title = "Security finding"
	}
	descParts := []string{}
	if f.Description != "" {
		descParts = append(descParts, f.Description)
	}
	if f.Remediation != "" {
		descParts = append(descParts, "Remediation: "+f.Remediation)
	}
	if f.Endpoint != "" {
		descParts = append(descParts, "Endpoint: "+f.Endpoint)
	}
	if f.Parameter != "" {
		descParts = append(descParts, "Parameter: "+f.Parameter)
	}
	desc := RedactSensitive(strings.Join(descParts, "\n"))
	ev := Evidence{ReportPath: reportPath, ArtifactSHA256: artifactSHA, Snippet: RedactSensitive(f.Evidence)}
	if len(f.Headers) > 0 {
		b, _ := json.Marshal(RedactHeaders(f.Headers))
		if len(b) > 0 {
			if ev.Snippet != "" {
				ev.Snippet += "\n"
			}
			ev.Snippet += "Headers: " + string(b)
		}
	}
	sev := severityClass(f.Severity)
	if sev == "unknown" {
		sev = strings.ToLower(strings.TrimSpace(f.Severity))
	}
	if sev == "" {
		sev = "info"
	}
	issue := IssueTicket{
		Provider:    "local",
		Title:       RedactSensitive(title),
		Description: desc,
		Severity:    sev,
		Category:    strings.TrimSpace(f.Category),
		Status:      StatusOpen,
		Target:      strings.TrimSpace(f.Target),
		Evidence:    ev,
		SeenCount:   1,
		CreatedAt:   now.UTC(),
		UpdatedAt:   now.UTC(),
		Source:      source,
		Fingerprint: f.Fingerprint(),
		Audit:       []AuditEntry{{At: now.UTC(), Action: "created", Details: "created from finding"}},
	}
	if f.FindingID != "" {
		issue.FindingIDs = []string{f.FindingID}
	}
	return issue
}

// ParseFindingsFromReport extracts findings from common Sift JSON report shapes.
func ParseFindingsFromReport(data []byte) ([]FindingForTicket, error) {
	var anyv any
	if err := json.Unmarshal(data, &anyv); err != nil {
		return nil, fmt.Errorf("ticketing: parse report: %w", err)
	}
	// top-level array
	if arr, ok := anyv.([]any); ok {
		return mapToFindings(arr, ""), nil
	}
	obj, ok := anyv.(map[string]any)
	if !ok {
		return nil, errors.New("ticketing: unsupported report format")
	}
	target := stringField(obj, "target", "target_url", "base_url", "url")

	out := []FindingForTicket{}
	seen := map[string]bool{}
	add := func(fs []FindingForTicket) {
		for _, f := range fs {
			if f.Target == "" {
				f.Target = target
			}
			fp := f.Fingerprint()
			if seen[fp] {
				continue
			}
			seen[fp] = true
			out = append(out, f)
		}
	}

	for _, key := range []string{"findings", "vulnerabilities", "vulns", "issues", "results", "passive", "intrusive", "scan_findings"} {
		if arr, ok := obj[key].([]any); ok {
			add(mapToFindings(arr, target))
		}
	}
	// nested common shapes
	if sec, ok := obj["security"].(map[string]any); ok {
		if arr, ok := sec["findings"].([]any); ok {
			add(mapToFindings(arr, target))
		}
		if arr, ok := sec["vulnerabilities"].([]any); ok {
			add(mapToFindings(arr, target))
		}
	}
	// OWASP/dashboard report: categories[].findings_detail / findings
	if cats, ok := obj["categories"].([]any); ok {
		for _, c := range cats {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			catName := stringField(cm, "name", "category", "id")
			catID := stringField(cm, "id")
			for _, k := range []string{"findings_detail", "findingsDetail", "findings_details"} {
				if arr, ok := cm[k].([]any); ok {
					fs := mapToFindings(arr, target)
					for i := range fs {
						if fs[i].Category == "" {
							fs[i].Category = catName
						}
						if fs[i].RuleID == "" && catID != "" {
							fs[i].RuleID = catID
						}
					}
					add(fs)
				}
			}
			// fallback: string findings (no detail objects)
			if arr, ok := cm["findings"].([]any); ok {
				for _, it := range arr {
					s, ok := it.(string)
					if !ok || strings.TrimSpace(s) == "" {
						continue
					}
					f := FindingForTicket{Target: target, Category: catName, RuleID: catID, Title: strings.TrimSpace(s), Severity: "info"}
					// try to extract [HIGH] prefix
					up := strings.ToUpper(strings.TrimSpace(s))
					for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
						prefix := "[" + sev + "]"
						if strings.HasPrefix(up, prefix) {
							f.Severity = strings.ToLower(sev)
							f.Title = strings.TrimSpace(strings.TrimSpace(s)[len(prefix):])
							break
						}
					}
					add([]FindingForTicket{f})
				}
			}
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	// single finding-like object
	if stringField(obj, "title", "name") != "" && stringField(obj, "severity") != "" {
		return mapToFindings([]any{obj}, target), nil
	}
	return nil, fmt.Errorf("ticketing: unrecognized report format: expected Sift scan/run/diff JSON (findings/vulnerabilities/issues/results)")
}

func mapToFindings(arr []any, defaultTarget string) []FindingForTicket {
	out := make([]FindingForTicket, 0, len(arr))
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		f := FindingForTicket{
			FindingID:   stringField(m, "id", "finding_id", "key", "rule_id"),
			RuleID:      stringField(m, "rule_id", "rule", "id", "check_id"),
			Title:       stringField(m, "title", "name", "summary"),
			Severity:    stringField(m, "severity", "level", "risk"),
			Category:    stringField(m, "category", "type", "owasp", "cwe"),
			Target:      stringField(m, "target", "target_url", "host", "url", "base_url"),
			Endpoint:    stringField(m, "endpoint", "path", "url", "uri"),
			Parameter:   stringField(m, "parameter", "param", "field"),
			Description: stringField(m, "description", "details", "message"),
			Remediation: stringField(m, "remediation", "fix", "recommendation"),
			Evidence:    stringField(m, "evidence", "snippet", "proof", "poc"),
		}
		if f.Target == "" {
			f.Target = defaultTarget
		}
		if f.Title == "" && f.Description != "" {
			f.Title = truncate(f.Description, 80)
		}
		// Some report shapes embed severity in title like "[HIGH] ...".
		if strings.TrimSpace(f.Severity) == "" {
			up := strings.ToUpper(strings.TrimSpace(f.Title))
			for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
				prefix := "[" + sev + "]"
				if strings.HasPrefix(up, prefix) {
					f.Severity = strings.ToLower(sev)
					f.Title = strings.TrimSpace(strings.TrimSpace(f.Title)[len(prefix):])
					break
				}
			}
		}
		out = append(out, f)
	}
	return out
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				return strings.TrimSpace(x)
			}
		case float64:
			return fmt.Sprintf("%v", x)
		case bool:
			if x {
				return "true"
			}
			return "false"
		}
	}
	return ""
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func defaultStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".sift/tickets.json"
	}
	return filepath.Join(home, ".sift", "tickets.json")
}
