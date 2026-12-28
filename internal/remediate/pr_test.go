package remediate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// mockAPI records every request and answers through handle.
type mockAPI struct {
	mu     sync.Mutex
	calls  []string
	bodies []map[string]any
	server *httptest.Server
}

func newMockAPI(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, body map[string]any) (status int, resp string)) *mockAPI {
	t.Helper()
	m := &mockAPI{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
		}
		m.mu.Lock()
		m.calls = append(m.calls, r.Method+" "+r.URL.Path)
		m.bodies = append(m.bodies, body)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		status, resp := handle(w, r, body)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockAPI) sawCall(want string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if c == want {
			return true
		}
	}
	return false
}

func (m *mockAPI) bodyFor(method, pathContains string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, c := range m.calls {
		if strings.HasPrefix(c, method+" ") && strings.Contains(c, pathContains) {
			return m.bodies[i]
		}
	}
	return nil
}

func TestCreatePRGitHub(t *testing.T) {
	m := newMockAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) (int, string) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/bank":
			return 200, `{"default_branch":"main"}`
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/bank/git/ref/heads/main":
			return 200, `{"object":{"sha":"base123"}}`
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/bank/git/refs":
			return 201, `{}`
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/existing.go"):
			return 200, `{"sha":"oldsha"}`
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			return 404, `{"message":"Not Found"}`
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/contents/"):
			return 200, `{}`
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/bank/pulls":
			return 201, `{"html_url":"https://github.example/acme/bank/pull/7","number":7}`
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		return 500, `{}`
	})

	res, err := CreatePR(context.Background(), []FileChange{
		{Path: "api/handler.go", Content: []byte("package api\n")},
		{Path: "existing.go", Content: []byte("// x\n")},
	}, PROptions{
		Provider: "github", Owner: "acme", Repo: "bank", Branch: "sift-fix-1",
		Title: "fix: sql injection", Token: "tok", APIBase: m.server.URL,
	})
	if err != nil {
		t.Fatalf("CreatePR: %v", err)
	}
	if res.Provider != "github" || res.URL != "https://github.example/acme/bank/pull/7" || res.Number != 7 {
		t.Fatalf("result = %+v", res)
	}
	for _, want := range []string{
		"GET /repos/acme/bank",
		"GET /repos/acme/bank/git/ref/heads/main",
		"POST /repos/acme/bank/git/refs",
		"PUT /repos/acme/bank/contents/api/handler.go",
		"PUT /repos/acme/bank/contents/existing.go",
		"POST /repos/acme/bank/pulls",
	} {
		if !m.sawCall(want) {
			t.Errorf("missing call %s (have %v)", want, m.calls)
		}
	}
	branch := m.bodyFor("POST", "/git/refs")
	if branch["ref"] != "refs/heads/sift-fix-1" || branch["sha"] != "base123" {
		t.Errorf("branch body = %v", branch)
	}
	put := m.bodyFor("PUT", "/contents/api/handler.go")
	if got := put["content"].(string); got != base64.StdEncoding.EncodeToString([]byte("package api\n")) {
		t.Errorf("content = %q", got)
	}
	if _, ok := put["sha"]; ok {
		t.Errorf("a new file carried a sha: %v", put)
	}
	if existing := m.bodyFor("PUT", "/contents/existing.go"); existing["sha"] != "oldsha" {
		t.Errorf("an existing file must carry its sha: %v", existing)
	}
	if res.Requests != 8 {
		t.Errorf("requests = %d, want 8", res.Requests)
	}
}

func TestCreatePRGitLab(t *testing.T) {
	m := newMockAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) (int, string) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/projects/acme/bank"):
			return 200, `{"default_branch":"main"}`
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/repository/branches"):
			return 201, `{}`
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/existing.py"):
			return 200, `{"file_name":"existing.py"}`
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/repository/files/"):
			return 404, `{"message":"404 File Not Found"}`
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/repository/commits"):
			return 201, `{}`
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/merge_requests"):
			return 201, `{"web_url":"https://gitlab.example/acme/bank/-/merge_requests/5","iid":5}`
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		return 500, `{}`
	})

	res, err := CreatePR(context.Background(), []FileChange{
		{Path: "new.py", Content: []byte("x = 1\n")},
		{Path: "existing.py", Content: []byte("y = 2\n")},
	}, PROptions{
		Provider: "gitlab", Owner: "acme", Repo: "bank", Branch: "sift-fix-1",
		Title: "fix", Token: "tok", APIBase: m.server.URL,
	})
	if err != nil {
		t.Fatalf("CreatePR: %v", err)
	}
	if res.Provider != "gitlab" || res.Number != 5 || res.URL == "" {
		t.Fatalf("result = %+v", res)
	}
	commit := m.bodyFor("POST", "/repository/commits")
	actions, _ := commit["actions"].([]any)
	if len(actions) != 2 {
		t.Fatalf("actions = %v", commit)
	}
	first := actions[0].(map[string]any)
	if first["action"] != "create" || first["file_path"] != "new.py" || first["content"] != "x = 1\n" {
		t.Errorf("new file action = %v", first)
	}
	second := actions[1].(map[string]any)
	if second["action"] != "update" || second["file_path"] != "existing.py" {
		t.Errorf("existing file action = %v", second)
	}
	mr := m.bodyFor("POST", "/merge_requests")
	if mr["source_branch"] != "sift-fix-1" || mr["target_branch"] != "main" {
		t.Errorf("merge request body = %v", mr)
	}
}

func TestCreatePRErrors(t *testing.T) {
	ctx := context.Background()
	files := []FileChange{{Path: "a.go", Content: []byte("x")}}
	cases := map[string]PROptions{
		"no files":     {Provider: "github", Owner: "o", Repo: "r", Branch: "b", Token: "t"},
		"no owner":     {Provider: "github", Branch: "b", Token: "t"},
		"no branch":    {Provider: "github", Owner: "o", Repo: "r", Token: "t"},
		"no token":     {Provider: "github", Owner: "o", Repo: "r", Branch: "b"},
		"bad provider": {Provider: "bitbucket", Owner: "o", Repo: "r", Branch: "b", Token: "t"},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "no files" {
				if _, err := CreatePR(ctx, nil, opts); err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if _, err := CreatePR(ctx, files, opts); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	// An HTTP error is surfaced with the status.
	m := newMockAPI(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) (int, string) {
		return 401, `{"message":"Bad credentials"}`
	})
	_, err := CreatePR(ctx, files, PROptions{Provider: "github", Owner: "o", Repo: "r", Branch: "b", Token: "t", APIBase: m.server.URL})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRemote(t *testing.T) {
	cases := []struct {
		remote   string
		provider string
		owner    string
		repo     string
	}{
		{"https://github.com/acme/bank.git", "github", "acme", "bank"},
		{"git@github.com:acme/bank.git", "github", "acme", "bank"},
		{"ssh://git@github.com/acme/bank", "github", "acme", "bank"},
		{"https://gitlab.com/group/sub/bank.git", "gitlab", "group/sub", "bank"},
		{"git@gitlab.com:group/bank.git", "gitlab", "group", "bank"},
	}
	for _, tc := range cases {
		provider, owner, repo, err := ParseRemote(tc.remote)
		if err != nil {
			t.Errorf("%s: %v", tc.remote, err)
			continue
		}
		if provider != tc.provider || owner != tc.owner || repo != tc.repo {
			t.Errorf("%s = %s %s/%s, want %s %s/%s", tc.remote, provider, owner, repo, tc.provider, tc.owner, tc.repo)
		}
	}
	for _, bad := range []string{"", "not-a-remote", "https://github.com/only"} {
		if _, _, _, err := ParseRemote(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDetectRemote(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := `[core]
	repositoryformatversion = 0
[remote "origin"]
	url = git@gitlab.com:acme/bank.git
	fetch = +refs/heads/*:refs/remotes/origin/*
`
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	provider, owner, repo, err := DetectRemote(dir)
	if err != nil {
		t.Fatal(err)
	}
	if provider != "gitlab" || owner != "acme" || repo != "bank" {
		t.Fatalf("detected %s %s/%s", provider, owner, repo)
	}
	if _, _, _, err := DetectRemote(t.TempDir()); err == nil {
		t.Fatal("a repo without .git/config was accepted")
	}
}

func TestTokenFromEnv(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "gh")
	t.Setenv("GITLAB_TOKEN", "gl")
	if got := TokenFromEnv("github"); got != "gh" {
		t.Errorf("github token = %q", got)
	}
	if got := TokenFromEnv("gitlab"); got != "gl" {
		t.Errorf("gitlab token = %q", got)
	}
}
