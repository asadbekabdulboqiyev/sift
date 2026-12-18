// Package ticketing exports Sift findings to issue trackers (Jira, GitLab)
// and polls ticket status back so a fixed ticket can trigger a re-verification
// run.
//
// Two rules shape it:
//
//   - A finding leaving Sift is evidence, not a data dump. PoC text is
//     sanitized first: authorization headers, bearer tokens, cookies,
//     passwords and private keys are redacted, and the text is length-capped.
//   - A tracker outage must not lose the other exports. Export reports every
//     failure (joined) together with the tickets it did create.
package ticketing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Sentinel errors.
var (
	ErrInvalidConfig  = errors.New("ticketing: invalid config")
	ErrTicketNotFound = errors.New("ticketing: ticket not found")
)

// maxPoCBytes caps the sanitized PoC sent to a tracker.
const maxPoCBytes = 8 << 10

// Finding is the tracker-facing view of a Sift finding.
type Finding struct {
	ID          string
	Title       string
	Severity    string
	Target      string
	Description string
	PoC         string
	Remediation string
}

// Ticket is a created issue.
type Ticket struct {
	// ID is the tracker's numeric/internal id.
	ID string
	// Key is the human identifier (Jira "SEC-12", GitLab iid).
	Key string
	// URL is the browsable issue URL.
	URL string
	// Status is the tracker state at creation time.
	Status string
}

// Connector is one issue tracker.
type Connector interface {
	Create(ctx context.Context, f Finding) (Ticket, error)
	Status(ctx context.Context, key string) (string, error)
}

// severityRank orders severity names.
func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Export sends every finding at or above minSeverity. It keeps going after a
// single failure and returns the created tickets plus the joined errors.
func Export(ctx context.Context, c Connector, findings []Finding, minSeverity string) ([]Ticket, error) {
	if c == nil {
		return nil, errors.New("ticketing: nil connector")
	}
	min := severityRank(minSeverity)
	var tickets []Ticket
	var errs []error
	for _, f := range findings {
		if severityRank(f.Severity) < min {
			continue
		}
		f.PoC = SanitizePoC(f.PoC)
		t, err := c.Create(ctx, f)
		if err != nil {
			errs = append(errs, fmt.Errorf("ticketing: export %s: %w", f.ID, err))
			continue
		}
		tickets = append(tickets, t)
	}
	return tickets, errors.Join(errs...)
}

// Redaction patterns. Each is applied in order; the order matters because a
// private key block would otherwise be partially matched by value patterns.
var (
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	awsKeyRe     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	authHeaderRe = regexp.MustCompile(`(?i)\b(authorization|x-api-key|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n]+`)
	bearerRe     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	secretKVRe   = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*["']?[^"'\s,;]+`)
	jwtRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b`)
)

// SanitizePoC redacts credentials from a proof-of-concept before it is sent to
// a third-party tracker and caps its size. It never returns the input's
// secrets: every replacement drops the matched value.
func SanitizePoC(s string) string {
	if s == "" {
		return ""
	}
	s = privateKeyRe.ReplaceAllString(s, "[redacted private key]")
	s = jwtRe.ReplaceAllString(s, "[redacted jwt]")
	s = awsKeyRe.ReplaceAllString(s, "[redacted aws key id]")
	s = authHeaderRe.ReplaceAllStringFunc(s, func(m string) string {
		name, _, _ := strings.Cut(m, ":")
		if !strings.Contains(m, ":") {
			name, _, _ = strings.Cut(m, "=")
		}
		return strings.TrimSpace(name) + ": [redacted]"
	})
	s = bearerRe.ReplaceAllString(s, "$1 [redacted]")
	s = secretKVRe.ReplaceAllString(s, "$1=[redacted]")
	if len(s) > maxPoCBytes {
		s = s[:maxPoCBytes] + "\n…[truncated]"
	}
	return s
}

// --- Jira ---

// JiraConfig configures the Jira REST v3 connector.
type JiraConfig struct {
	// BaseURL is the site root, e.g. https://bank.atlassian.net.
	BaseURL  string
	Email    string
	APIToken string
	// ProjectKey is the target project, e.g. SEC.
	ProjectKey string
	// IssueType defaults to "Bug".
	IssueType  string
	HTTPClient *http.Client
	// Timeout bounds one request (default 15s).
	Timeout time.Duration
}

// Jira is the Jira connector.
type Jira struct {
	cfg    JiraConfig
	client *http.Client
}

// NewJira validates cfg.
func NewJira(cfg JiraConfig) (*Jira, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: Jira BaseURL", ErrInvalidConfig)
	}
	if cfg.Email == "" || cfg.APIToken == "" {
		return nil, fmt.Errorf("%w: Jira email and API token are required", ErrInvalidConfig)
	}
	if cfg.ProjectKey == "" {
		return nil, fmt.Errorf("%w: Jira project key is required", ErrInvalidConfig)
	}
	if cfg.IssueType == "" {
		cfg.IssueType = "Bug"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return &Jira{cfg: cfg, client: cfg.HTTPClient}, nil
}

func (j *Jira) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(j.cfg.BaseURL, "/")+path, rdr)
	if err != nil {
		return err
	}
	req.SetBasicAuth(j.cfg.Email, j.cfg.APIToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return fmt.Errorf("ticketing: jira request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("ticketing: jira response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrTicketNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Never include the request (it carries the token); the body of a Jira
		// error is a JSON message, trimmed to stay short.
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("ticketing: jira %s %s: HTTP %d %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("ticketing: jira response: %w", err)
		}
	}
	return nil
}

// adfDoc renders plain lines as an Atlassian Document Format document.
func adfDoc(lines ...string) map[string]any {
	var content []any
	for _, line := range lines {
		if line == "" {
			continue
		}
		content = append(content, map[string]any{
			"type":    "paragraph",
			"content": []any{map[string]any{"type": "text", "text": line}},
		})
	}
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

// Create opens a Jira issue for f. The PoC is sanitized here as well as in
// Export, so a caller using the connector directly cannot leak credentials.
func (j *Jira) Create(ctx context.Context, f Finding) (Ticket, error) {
	f.PoC = SanitizePoC(f.PoC)
	desc := []string{
		"Target: " + f.Target,
		"Severity: " + f.Severity,
		"Sift finding: " + f.ID,
		"",
		f.Description,
	}
	if f.PoC != "" {
		desc = append(desc, "", "PoC (sanitized):", f.PoC)
	}
	if f.Remediation != "" {
		desc = append(desc, "", "Remediation:", f.Remediation)
	}
	body := map[string]any{"fields": map[string]any{
		"project":     map[string]any{"key": j.cfg.ProjectKey},
		"summary":     "[Sift] " + f.Title,
		"issuetype":   map[string]any{"name": j.cfg.IssueType},
		"labels":      []string{"sift", "severity-" + strings.ToLower(f.Severity)},
		"description": adfDoc(desc...),
	}}
	var out struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := j.do(ctx, http.MethodPost, "/rest/api/3/issue", body, &out); err != nil {
		return Ticket{}, err
	}
	return Ticket{ID: out.ID, Key: out.Key, URL: strings.TrimRight(j.cfg.BaseURL, "/") + "/browse/" + out.Key}, nil
}

// Status returns the Jira status name of key.
func (j *Jira) Status(ctx context.Context, key string) (string, error) {
	var out struct {
		Fields struct {
			Status struct {
				Name string `json:"name"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := j.do(ctx, http.MethodGet, "/rest/api/3/issue/"+url.PathEscape(key)+"?fields=status", nil, &out); err != nil {
		return "", err
	}
	return out.Fields.Status.Name, nil
}

// --- GitLab ---

// GitLabConfig configures the GitLab Issues connector.
type GitLabConfig struct {
	// BaseURL is the GitLab root, e.g. https://gitlab.example.
	BaseURL string
	Token   string
	// ProjectID is the numeric id or the URL-encoded path.
	ProjectID  string
	HTTPClient *http.Client
	Timeout    time.Duration
}

// GitLab is the GitLab connector.
type GitLab struct {
	cfg    GitLabConfig
	client *http.Client
}

// NewGitLab validates cfg.
func NewGitLab(cfg GitLabConfig) (*GitLab, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: GitLab BaseURL", ErrInvalidConfig)
	}
	if cfg.Token == "" || cfg.ProjectID == "" {
		return nil, fmt.Errorf("%w: GitLab token and project id are required", ErrInvalidConfig)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return &GitLab{cfg: cfg, client: cfg.HTTPClient}, nil
}

func (g *GitLab) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.cfg.BaseURL, "/")+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", g.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("ticketing: gitlab request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("ticketing: gitlab response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrTicketNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("ticketing: gitlab %s %s: HTTP %d %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("ticketing: gitlab response: %w", err)
		}
	}
	return nil
}

// Create opens a GitLab issue for f. The PoC is sanitized here as well as in
// Export, so a caller using the connector directly cannot leak credentials.
func (g *GitLab) Create(ctx context.Context, f Finding) (Ticket, error) {
	f.PoC = SanitizePoC(f.PoC)
	desc := "**Target:** " + f.Target + "\n\n**Severity:** " + f.Severity + "\n\n**Sift finding:** " + f.ID + "\n\n" + f.Description
	if f.PoC != "" {
		desc += "\n\n**PoC (sanitized):**\n```\n" + f.PoC + "\n```"
	}
	if f.Remediation != "" {
		desc += "\n\n**Remediation:** " + f.Remediation
	}
	var out struct {
		IID    int    `json:"iid"`
		ID     int    `json:"id"`
		WebURL string `json:"web_url"`
		State  string `json:"state"`
	}
	body := map[string]any{
		"title":       "[Sift] " + f.Title,
		"description": desc,
		"labels":      "sift,severity-" + strings.ToLower(f.Severity),
	}
	if err := g.do(ctx, http.MethodPost, "/api/v4/projects/"+url.PathEscape(g.cfg.ProjectID)+"/issues", body, &out); err != nil {
		return Ticket{}, err
	}
	return Ticket{ID: fmt.Sprint(out.ID), Key: fmt.Sprint(out.IID), URL: out.WebURL, Status: out.State}, nil
}

// Status returns the state ("opened", "closed") of issue iid.
func (g *GitLab) Status(ctx context.Context, key string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	if err := g.do(ctx, http.MethodGet, "/api/v4/projects/"+url.PathEscape(g.cfg.ProjectID)+"/issues/"+url.PathEscape(key), nil, &out); err != nil {
		return "", err
	}
	return out.State, nil
}
