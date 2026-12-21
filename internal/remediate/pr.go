package remediate

// pr.go - the pull-request client.
//
// The fix engine produces a reviewed patch; this client turns it into a
// branch and a PR on the two hosts banks actually use, with nothing but
// net/http. It never merges: opening the PR is the hand-off to a human.
//
// Auth is a token in the environment (GITHUB_TOKEN / GITLAB_TOKEN); the
// API base is overridable so the tests can drive a local httptest server
// instead of the real hosts.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileChange is one file in the PR.
type FileChange struct {
	Path    string // repo-relative, slash separated
	Content []byte
}

// PROptions configures CreatePR.
type PROptions struct {
	Provider string // github or gitlab (default: github)
	Owner    string
	Repo     string
	Base     string // target branch (default: the repository's default branch)
	Branch   string // new branch (required)
	Title    string
	Body     string
	Token    string
	APIBase  string // override for tests/self-hosted
	Client   *http.Client
}

// PRResult is the created pull request.
type PRResult struct {
	Provider string `json:"provider"`
	Branch   string `json:"branch"`
	URL      string `json:"url"`
	Number   int    `json:"number"`
	Requests int    `json:"requests"`
}

// CreatePR pushes the files to a new branch and opens the pull request.
func CreatePR(ctx context.Context, files []FileChange, opts PROptions) (*PRResult, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("pr: no files to push")
	}
	if opts.Owner == "" || opts.Repo == "" {
		return nil, fmt.Errorf("pr: owner and repository are required")
	}
	if opts.Branch == "" {
		return nil, fmt.Errorf("pr: a branch name is required")
	}
	if opts.Token == "" {
		return nil, fmt.Errorf("pr: a token is required (GITHUB_TOKEN or GITLAB_TOKEN)")
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := &apiClient{client: client, token: opts.Token}
	switch strings.ToLower(opts.Provider) {
	case "", "github":
		c.provider = "github"
		c.base = strings.TrimRight(firstNonEmptyStr(opts.APIBase, "https://api.github.com"), "/")
		res, err := createGitHubPR(ctx, c, files, opts)
		if err != nil {
			return nil, err
		}
		res.Requests = c.requests
		return res, nil
	case "gitlab":
		c.provider = "gitlab"
		c.base = strings.TrimRight(firstNonEmptyStr(opts.APIBase, "https://gitlab.com/api/v4"), "/")
		res, err := createGitLabPR(ctx, c, files, opts)
		if err != nil {
			return nil, err
		}
		res.Requests = c.requests
		return res, nil
	}
	return nil, fmt.Errorf("pr: unknown provider %q (use github or gitlab)", opts.Provider)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// apiClient carries the auth and counts requests for the result.
type apiClient struct {
	provider string
	base     string
	token    string
	client   *http.Client
	requests int
}

// call performs one JSON request. out may be nil.
func (c *apiClient) call(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sift-fix")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.provider == "github" {
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	} else {
		req.Header.Set("PRIVATE-TOKEN", c.token)
	}
	c.requests++
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, truncate(string(raw), 300))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// -----------------------------------------------------------------------------
// GitHub
// -----------------------------------------------------------------------------

func createGitHubPR(ctx context.Context, c *apiClient, files []FileChange, opts PROptions) (*PRResult, error) {
	repoPath := fmt.Sprintf("/repos/%s/%s", url.PathEscape(opts.Owner), url.PathEscape(opts.Repo))
	base := opts.Base
	if base == "" {
		var repo struct {
			DefaultBranch string `json:"default_branch"`
		}
		if err := c.call(ctx, http.MethodGet, repoPath, nil, &repo); err != nil {
			return nil, fmt.Errorf("pr: read repository: %w", err)
		}
		if repo.DefaultBranch == "" {
			return nil, fmt.Errorf("pr: the repository has no default branch")
		}
		base = repo.DefaultBranch
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := c.call(ctx, http.MethodGet, repoPath+"/git/ref/heads/"+url.PathEscape(base), nil, &ref); err != nil {
		return nil, fmt.Errorf("pr: read base ref: %w", err)
	}
	if ref.Object.SHA == "" {
		return nil, fmt.Errorf("pr: base ref %q has no sha", base)
	}
	if err := c.call(ctx, http.MethodPost, repoPath+"/git/refs", map[string]string{
		"ref": "refs/heads/" + opts.Branch, "sha": ref.Object.SHA,
	}, nil); err != nil {
		return nil, fmt.Errorf("pr: create branch: %w", err)
	}
	message := opts.Title
	if message == "" {
		message = "sift fix"
	}
	for _, f := range files {
		var existing struct {
			SHA string `json:"sha"`
		}
		sha := ""
		getErr := c.call(ctx, http.MethodGet, repoPath+"/contents/"+escapePath(f.Path)+"?ref="+url.QueryEscape(base), nil, &existing)
		if getErr == nil {
			sha = existing.SHA
		}
		payload := map[string]string{
			"message": message,
			"content": base64.StdEncoding.EncodeToString(f.Content),
			"branch":  opts.Branch,
		}
		if sha != "" {
			payload["sha"] = sha
		}
		if err := c.call(ctx, http.MethodPut, repoPath+"/contents/"+escapePath(f.Path), payload, nil); err != nil {
			return nil, fmt.Errorf("pr: write %s: %w", f.Path, err)
		}
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
		Number  int    `json:"number"`
	}
	if err := c.call(ctx, http.MethodPost, repoPath+"/pulls", map[string]string{
		"title": opts.Title, "head": opts.Branch, "base": base, "body": opts.Body,
	}, &pr); err != nil {
		return nil, fmt.Errorf("pr: open pull request: %w", err)
	}
	return &PRResult{Provider: "github", Branch: opts.Branch, URL: pr.HTMLURL, Number: pr.Number}, nil
}

// escapePath escapes each segment of a repo path, keeping the slashes.
func escapePath(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// -----------------------------------------------------------------------------
// GitLab
// -----------------------------------------------------------------------------

func createGitLabPR(ctx context.Context, c *apiClient, files []FileChange, opts PROptions) (*PRResult, error) {
	project := "/projects/" + url.PathEscape(opts.Owner+"/"+opts.Repo)
	base := opts.Base
	if base == "" {
		var repo struct {
			DefaultBranch string `json:"default_branch"`
		}
		if err := c.call(ctx, http.MethodGet, project, nil, &repo); err != nil {
			return nil, fmt.Errorf("pr: read project: %w", err)
		}
		if repo.DefaultBranch == "" {
			return nil, fmt.Errorf("pr: the project has no default branch")
		}
		base = repo.DefaultBranch
	}
	if err := c.call(ctx, http.MethodPost,
		project+"/repository/branches?branch="+url.QueryEscape(opts.Branch)+"&ref="+url.QueryEscape(base),
		nil, nil); err != nil {
		return nil, fmt.Errorf("pr: create branch: %w", err)
	}
	actions := make([]map[string]string, 0, len(files))
	for _, f := range files {
		action := "update"
		// A file that does not exist on the base branch must be created.
		var probe map[string]any
		if err := c.call(ctx, http.MethodGet, project+"/repository/files/"+url.PathEscape(f.Path)+"?ref="+url.QueryEscape(base), nil, &probe); err != nil {
			action = "create"
		}
		actions = append(actions, map[string]string{
			"action": action, "file_path": f.Path, "content": string(f.Content),
		})
	}
	message := opts.Title
	if message == "" {
		message = "sift fix"
	}
	if err := c.call(ctx, http.MethodPost, project+"/repository/commits", map[string]any{
		"branch": opts.Branch, "commit_message": message, "actions": actions,
	}, nil); err != nil {
		return nil, fmt.Errorf("pr: commit: %w", err)
	}
	var mr struct {
		WebURL string `json:"web_url"`
		IID    int    `json:"iid"`
	}
	if err := c.call(ctx, http.MethodPost, project+"/merge_requests", map[string]string{
		"source_branch": opts.Branch, "target_branch": base,
		"title": opts.Title, "description": opts.Body,
	}, &mr); err != nil {
		return nil, fmt.Errorf("pr: open merge request: %w", err)
	}
	return &PRResult{Provider: "gitlab", Branch: opts.Branch, URL: mr.WebURL, Number: mr.IID}, nil
}

// -----------------------------------------------------------------------------
// Remote detection
// -----------------------------------------------------------------------------

// ParseRemote extracts owner, repository and provider from a git remote URL:
// https://github.com/o/r.git, git@gitlab.com:o/r.git, ssh://git@host/o/r.
func ParseRemote(remote string) (provider, owner, repo string, err error) {
	raw := strings.TrimSpace(remote)
	if raw == "" {
		return "", "", "", fmt.Errorf("pr: empty remote")
	}
	host := ""
	path := ""
	if i := strings.Index(raw, "://"); i >= 0 {
		u, perr := url.Parse(raw)
		if perr != nil {
			return "", "", "", fmt.Errorf("pr: parse remote: %w", perr)
		}
		host, path = u.Hostname(), u.Path
	} else if i := strings.Index(raw, "@"); i >= 0 && strings.Contains(raw[i:], ":") {
		// scp-like: git@github.com:owner/repo.git
		rest := raw[i+1:]
		h, p, _ := strings.Cut(rest, ":")
		host, path = h, p
	} else {
		return "", "", "", fmt.Errorf("pr: unrecognised remote %q", remote)
	}
	path = strings.Trim(strings.TrimSuffix(path, ".git"), "/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("pr: remote %q carries no owner/repository", remote)
	}
	repo = parts[len(parts)-1]
	switch {
	case strings.Contains(host, "gitlab"):
		// GitLab projects may live in nested groups: the namespace is the
		// whole path before the project name.
		provider = "gitlab"
		owner = strings.Join(parts[:len(parts)-1], "/")
	case strings.Contains(host, "github"):
		provider = "github"
		if len(parts) != 2 {
			return "", "", "", fmt.Errorf("pr: GitHub remote %q must be owner/repository", remote)
		}
		owner = parts[0]
	default:
		// Self-hosted GitHub Enterprise or an explicit --remote override.
		provider = "github"
		owner = parts[len(parts)-2]
	}
	return provider, owner, repo, nil
}

// DetectRemote reads the origin URL from a repository's .git/config.
func DetectRemote(repoDir string) (provider, owner, repo string, err error) {
	data, err := os.ReadFile(filepath.Join(repoDir, ".git", "config")) // #nosec G304 -- operator-selected repo
	if err != nil {
		return "", "", "", fmt.Errorf("pr: read .git/config: %w", err)
	}
	inOrigin := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inOrigin = trimmed == `[remote "origin"]`
			continue
		}
		if inOrigin && strings.HasPrefix(trimmed, "url") {
			_, value, ok := strings.Cut(trimmed, "=")
			if !ok {
				continue
			}
			return ParseRemote(strings.TrimSpace(value))
		}
	}
	return "", "", "", fmt.Errorf("pr: no origin remote in %s", filepath.Join(repoDir, ".git", "config"))
}

// TokenFromEnv returns the token for a provider from the environment.
func TokenFromEnv(provider string) string {
	if strings.EqualFold(provider, "gitlab") {
		return firstNonEmptyStr(os.Getenv("GITLAB_TOKEN"), os.Getenv("GL_TOKEN"))
	}
	return firstNonEmptyStr(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
}
