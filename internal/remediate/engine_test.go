package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureRepo = "testdata/repo"

// copyFixture copies the fixture repository so a test can patch it in place.
func copyFixture(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(fixtureRepo, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(fixtureRepo, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path) // #nosec G304 -- the fixture path comes from the walk
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	return dst
}

func TestRunPatchesTheFixtureRepo(t *testing.T) {
	repo := copyFixture(t)
	res, err := Run(Options{Repo: repo})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var got []string
	for _, f := range res.Files {
		rel, _ := filepath.Rel(repo, f.Path)
		got = append(got, filepath.ToSlash(rel))
	}
	want := []string{"app.js", "main.go", "nginx.conf", "settings.py", "sub/Caddyfile"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("patched %v, want %v", got, want)
	}
	for _, f := range res.Files {
		if strings.Contains(f.Path, "vendor") {
			t.Fatalf("vendor file was patched: %s", f.Path)
		}
		if f.Old == nil || string(f.Old) == string(f.New) {
			t.Fatalf("%s: no actual change", f.Path)
		}
	}
	// Every fix carries its rule and a line.
	for _, f := range res.Fixes() {
		if f.RuleID == "" || f.Path == "" {
			t.Errorf("incomplete fix: %+v", f)
		}
	}
}

func TestRunIsIdempotent(t *testing.T) {
	repo := copyFixture(t)
	first, err := Run(Options{Repo: repo})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range first.Files {
		if err := os.WriteFile(f.Path, f.New, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	second, err := Run(Options{Repo: repo})
	if err != nil {
		t.Fatal(err)
	}
	if second.Changed() {
		for _, f := range second.Files {
			t.Errorf("second pass still patched %s", f.Path)
		}
	}
}

func TestRunRuleSelection(t *testing.T) {
	repo := copyFixture(t)
	all := Rules()
	selected := SelectRules([]Category{CategoryInjection}, "", all)
	if len(selected) != 1 || selected[0].ID != "go/sql-concat" {
		t.Fatalf("injection selected %v", ids(selected))
	}
	res, err := Run(Options{Repo: repo, Rules: selected})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || !strings.HasSuffix(res.Files[0].Path, "main.go") {
		t.Fatalf("selected run patched %v", res.RelPaths())
	}
	// Keyword selection works without a category (TLS has no category).
	keyword := SelectRules(nil, "weak TLS cipher on the payment gateway", all)
	if len(keyword) == 0 {
		t.Fatal("keyword selection matched nothing")
	}
	found := false
	for _, r := range keyword {
		if r.ID == "go/tls-min-version" {
			found = true
		}
	}
	if !found {
		t.Fatalf("TLS rule not selected: %v", ids(keyword))
	}
}

func ids(rules []Rule) []string {
	out := make([]string, len(rules))
	for i := range rules {
		out[i] = rules[i].ID
	}
	return out
}

func TestRunRejectsBadRepo(t *testing.T) {
	if _, err := Run(Options{Repo: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("missing repo accepted")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(Options{Repo: file}); err == nil {
		t.Fatal("regular file accepted as a repo")
	}
}

func TestRunRecordsUnparsableGoAsSkip(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "broken.go"), []byte("package p\nfunc {"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Run(Options{Repo: repo})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Skips) == 0 || !strings.Contains(res.Skips[0].Reason, "parse") {
		t.Fatalf("skips = %+v, want a parse skip", res.Skips)
	}
	if res.Changed() {
		t.Fatal("broken file was patched")
	}
}

func TestKindForPath(t *testing.T) {
	cases := map[string]FileKind{
		"a/b.go": KindGo, "nginx.conf": KindNginx, "x/caddyfile": KindCaddy,
		"app.mjs": KindNode, "server.ts": KindNode, "mod.py": KindPython,
		"README.md": "", "Makefile": "",
	}
	for path, want := range cases {
		if got := KindForPath(path); got != want {
			t.Errorf("KindForPath(%q) = %q, want %q", path, got, want)
		}
	}
}
