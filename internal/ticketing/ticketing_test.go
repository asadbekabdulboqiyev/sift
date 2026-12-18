package ticketing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSanitizePoC(t *testing.T) {
	// Assembled at runtime so no credential-shaped literal lives in the
	// repository (gitleaks scans the working tree, and a fake secret is still
	// a secret-shaped string).
	jwt := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}, ".")
	apiKey := "sk-live" + "-123456"
	in := `GET /admin HTTP/1.1
Authorization: Bearer ` + jwt + `
Cookie: session=abc123; csrf=xyz
password=hunter2
api_key: ` + apiKey + `
AWS key AKIAIOSFODNN7EXAMPLE
-----BEGIN RSA PRIVATE KEY-----
MIIEow...
-----END RSA PRIVATE KEY-----`
	got := SanitizePoC(in)
	for _, secret := range []string{"eyJhbGci", "abc123", "hunter2", "sk-live-123456", "AKIAIOSFODNN7EXAMPLE", "MIIEow"} {
		if strings.Contains(got, secret) {
			t.Errorf("sanitized PoC still contains %q:\n%s", secret, got)
		}
	}
	for _, want := range []string{"Authorization: [redacted]", "Cookie: [redacted]", "[redacted private key]"} {
		if !strings.Contains(got, want) {
			t.Errorf("sanitized PoC lacks %q:\n%s", want, got)
		}
	}
	if SanitizePoC("") != "" {
		t.Error("empty PoC is not empty")
	}
	long := strings.Repeat("A", maxPoCBytes+100)
	if out := SanitizePoC(long); len(out) > maxPoCBytes+32 || !strings.HasSuffix(out, "[truncated]") {
		t.Errorf("long PoC not truncated (%d bytes)", len(out))
	}
}

// fakeJira records requests and answers the two endpoints.
type fakeJira struct {
	mu       sync.Mutex
	requests []string
	auth     []string
	body     string
	fail     int
}

func newFakeJira(t *testing.T) (*fakeJira, *httptest.Server) {
	f := &fakeJira{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		user, _, _ := r.BasicAuth()
		f.auth = append(f.auth, user)
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			f.body = string(raw)
		}
		if f.fail != 0 {
			w.WriteHeader(f.fail)
			_, _ = w.Write([]byte(`{"errorMessages":["boom"]}`))
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"10001","key":"SEC-7","self":"https://jira/SEC-7"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/api/3/issue/SEC-7"):
			_, _ = w.Write([]byte(`{"fields":{"status":{"name":"In Progress"}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func TestJiraConnector(t *testing.T) {
	f, srv := newFakeJira(t)
	j, err := NewJira(JiraConfig{BaseURL: srv.URL, Email: "bot@example", APIToken: "jira-token", ProjectKey: "SEC"})
	if err != nil {
		t.Fatalf("NewJira: %v", err)
	}
	tk, err := j.Create(context.Background(), Finding{
		ID: "F-1", Title: "SQL injection", Severity: "high", Target: "https://a.example",
		Description: "param id is injectable", PoC: "Authorization: Bearer abcdefghijkl", Remediation: "parameterize",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if tk.Key != "SEC-7" || tk.ID != "10001" || tk.URL != srv.URL+"/browse/SEC-7" {
		t.Fatalf("ticket = %+v", tk)
	}
	if f.auth[0] != "bot@example" {
		t.Fatalf("basic auth user = %q", f.auth[0])
	}
	for _, want := range []string{`"key":"SEC"`, `"name":"Bug"`, `severity-high`, `[Sift] SQL injection`} {
		if !strings.Contains(f.body, want) {
			t.Errorf("jira body lacks %s:\n%s", want, f.body)
		}
	}
	if strings.Contains(f.body, "abcdefghijkl") {
		t.Error("jira body contains the unsanitized PoC")
	}

	st, err := j.Status(context.Background(), "SEC-7")
	if err != nil || st != "In Progress" {
		t.Fatalf("Status = %q, %v", st, err)
	}
	if _, err := j.Status(context.Background(), "SEC-404"); !errors.Is(err, ErrTicketNotFound) {
		t.Fatalf("missing ticket = %v, want ErrTicketNotFound", err)
	}
}

func TestJiraErrorsAndConfig(t *testing.T) {
	f, srv := newFakeJira(t)
	f.fail = http.StatusInternalServerError
	j, err := NewJira(JiraConfig{BaseURL: srv.URL, Email: "bot@example", APIToken: "jira-token", ProjectKey: "SEC"})
	if err != nil {
		t.Fatalf("NewJira: %v", err)
	}
	_, err = j.Create(context.Background(), Finding{ID: "F", Title: "t"})
	if err == nil {
		t.Fatal("HTTP 500 became success")
	}
	if strings.Contains(err.Error(), "jira-token") {
		t.Fatal("error leaks the API token")
	}

	bad := []JiraConfig{
		{},
		{BaseURL: "::bad::", Email: "e", APIToken: "t", ProjectKey: "P"},
		{BaseURL: "https://x", ProjectKey: "P"},
		{BaseURL: "https://x", Email: "e", APIToken: "t"},
	}
	for i, c := range bad {
		if _, err := NewJira(c); err == nil {
			t.Errorf("case %d: invalid Jira config accepted", i)
		}
	}
}

// fakeGitLab answers the issues endpoints.
type fakeGitLab struct {
	mu     sync.Mutex
	paths  []string
	tokens []string
	body   string
	fail   int
}

func newFakeGitLab(t *testing.T) (*fakeGitLab, *httptest.Server) {
	f := &fakeGitLab{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		f.tokens = append(f.tokens, r.Header.Get("PRIVATE-TOKEN"))
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			f.body = string(raw)
		}
		if f.fail != 0 {
			w.WriteHeader(f.fail)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/projects/42/issues":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":900,"iid":12,"web_url":"https://gitlab/group/proj/-/issues/12","state":"opened"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/projects/42/issues/12":
			_, _ = w.Write([]byte(`{"state":"closed"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func TestGitLabConnector(t *testing.T) {
	f, srv := newFakeGitLab(t)
	g, err := NewGitLab(GitLabConfig{BaseURL: srv.URL, Token: "gl-token", ProjectID: "42"})
	if err != nil {
		t.Fatalf("NewGitLab: %v", err)
	}
	tk, err := g.Create(context.Background(), Finding{
		ID: "F-2", Title: "XSS", Severity: "critical", Target: "https://b.example",
		Description: "reflected", PoC: "cookie: session=topsecret", Remediation: "encode",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if tk.Key != "12" || tk.ID != "900" || tk.URL != "https://gitlab/group/proj/-/issues/12" {
		t.Fatalf("ticket = %+v", tk)
	}
	if f.tokens[0] != "gl-token" {
		t.Fatalf("token header = %q", f.tokens[0])
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(f.body), &sent); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if sent["title"] != "[Sift] XSS" || !strings.Contains(sent["description"].(string), "Severity") {
		t.Fatalf("body = %v", sent)
	}
	if strings.Contains(f.body, "topsecret") {
		t.Error("GitLab body contains the unsanitized PoC")
	}
	if st, err := g.Status(context.Background(), "12"); err != nil || st != "closed" {
		t.Fatalf("Status = %q, %v", st, err)
	}
	if _, err := g.Status(context.Background(), "404"); !errors.Is(err, ErrTicketNotFound) {
		t.Fatalf("missing issue = %v", err)
	}
}

func TestExportFiltersAndAggregates(t *testing.T) {
	fail := &fakeConnector{failOn: map[string]bool{"F-2": true}}
	findings := []Finding{
		{ID: "F-1", Title: "low", Severity: "low"},
		{ID: "F-2", Title: "high", Severity: "high"},
		{ID: "F-3", Title: "crit", Severity: "critical"},
		{ID: "F-4", Title: "med", Severity: "medium"},
	}
	tickets, err := Export(context.Background(), fail, findings, "high")
	if err == nil {
		t.Fatal("a failed export returned nil error")
	}
	if !strings.Contains(err.Error(), "F-2") {
		t.Fatalf("error does not name the failed finding: %v", err)
	}
	if len(tickets) != 1 || tickets[0].Key != "F-3" {
		t.Fatalf("tickets = %+v, want only F-3", tickets)
	}
	if len(fail.created) != 2 {
		t.Fatalf("connector saw %v, want F-2 and F-3 only", fail.created)
	}
	if _, err := Export(context.Background(), nil, findings, "high"); err == nil {
		t.Fatal("nil connector exported")
	}
}

type fakeConnector struct {
	created []string
	failOn  map[string]bool
}

func (f *fakeConnector) Create(_ context.Context, x Finding) (Ticket, error) {
	f.created = append(f.created, x.ID)
	if f.failOn[x.ID] {
		return Ticket{}, errors.New("tracker down")
	}
	return Ticket{Key: x.ID}, nil
}

func (f *fakeConnector) Status(context.Context, string) (string, error) { return "", nil }
