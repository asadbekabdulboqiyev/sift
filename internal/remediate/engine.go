package remediate

// engine.go - the deterministic patch engine.
//
// A Rule is a pure function over one file's bytes: it detects a vulnerable
// pattern and rewrites it, returning the fixes it applied. There is no model,
// no network and no randomness anywhere in the path, so the same repository
// and the same rule set always produce the same patch.
//
// The report only selects *which* rules run (through the existing Classify
// categories or a rule's keywords); a selected rule is then applied to every
// matching file in the repository. That is the honest contract: a scanner
// finding carries a URL, not a source line, so the engine cannot pretend to
// know which file the pentester meant. The patch is a reviewable starting
// point (and the PR client opens it as a branch, never merges it).

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FileKind is the engine's notion of a source type (independent of the
// playbook artifact languages).
type FileKind string

// The source kinds the engine understands.
const (
	KindGo     FileKind = "go"
	KindNginx  FileKind = "nginx"
	KindCaddy  FileKind = "caddy"
	KindNode   FileKind = "node"
	KindPython FileKind = "python"
)

// maxFileSize bounds one scanned file: a report or a generated blob is not a
// source file, and the engine never needs to patch megabytes.
const maxFileSize = 2 << 20

// Fix records one applied rewrite.
type Fix struct {
	RuleID string `json:"rule_id"`
	Title  string `json:"title"`
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Rule is one deterministic detector+fixer. Apply must be idempotent: running
// it on its own output produces no further fixes (the verification runner
// checks exactly that).
type Rule struct {
	ID         string
	Title      string
	Categories []Category
	Keywords   []string
	Kinds      []FileKind
	Apply      func(path string, src []byte) (out []byte, fixes []Fix, err error)
}

// FileResult is one changed file.
type FileResult struct {
	Path  string
	Old   []byte
	New   []byte
	Fixes []Fix
}

// Skip records a file the engine saw but did not patch.
type Skip struct {
	Path   string
	Reason string
}

// Result is the outcome of one engine run.
type Result struct {
	Repo  string
	Files []FileResult
	Skips []Skip
}

// Fixes returns every fix in file order.
func (r *Result) Fixes() []Fix {
	var out []Fix
	for _, f := range r.Files {
		out = append(out, f.Fixes...)
	}
	return out
}

// Changed reports whether anything was patched.
func (r *Result) Changed() bool { return len(r.Files) > 0 }

// Rules returns every rule the engine knows, in stable order.
func Rules() []Rule {
	out := append(goRules(), textRules()...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SelectRules picks the rules a report asks for: a rule runs when one of its
// categories is in cats or one of its keywords appears in text. An empty
// selection means "no rule matched the report", which the caller decides how
// to treat (the CLI falls back to every rule with a warning).
func SelectRules(cats []Category, text string, all []Rule) []Rule {
	catSet := make(map[Category]bool, len(cats))
	for _, c := range cats {
		catSet[c] = true
	}
	lower := strings.ToLower(text)
	var out []Rule
	for _, r := range all {
		hit := false
		for _, c := range r.Categories {
			if catSet[c] {
				hit = true
				break
			}
		}
		if !hit {
			for _, k := range r.Keywords {
				if strings.Contains(lower, k) {
					hit = true
					break
				}
			}
		}
		if hit {
			out = append(out, r)
		}
	}
	return out
}

// Options configures one engine run.
type Options struct {
	// Repo is the repository root to scan.
	Repo string
	// Rules is the rule set; nil means every rule.
	Rules []Rule
	// SkipDirs are directory names pruned from the walk (on top of the
	// built-in dependency/VCS list).
	SkipDirs []string
}

// defaultSkipDirs are never patched: version control, dependencies, build
// output. Patching a dependency would produce a diff that cannot be reviewed
// against the project's own code.
var defaultSkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, "vendor": true, "third_party": true,
	".sift": true, "dist": true, "build": true, ".venv": true, "__pycache__": true,
}

// KindForPath classifies a file by name and extension.
func KindForPath(path string) FileKind {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasSuffix(base, ".go"):
		return KindGo
	case base == "nginx.conf" || strings.HasSuffix(base, ".nginx"):
		return KindNginx
	case base == "caddyfile" || strings.HasSuffix(base, ".caddy"):
		return KindCaddy
	case strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".mjs") ||
		strings.HasSuffix(base, ".cjs") || strings.HasSuffix(base, ".ts"):
		return KindNode
	case strings.HasSuffix(base, ".py"):
		return KindPython
	}
	return ""
}

func ruleHandlesKind(r Rule, kind FileKind) bool {
	for _, k := range r.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Run scans the repository and applies the selected rules to every matching
// file. Per-file problems (an unparseable Go file, a rule error) are recorded
// as skips; only a walk or read failure aborts the run.
func Run(opts Options) (*Result, error) {
	root := strings.TrimSpace(opts.Repo)
	if root == "" {
		root = "."
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("fix: repo %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("fix: repo %s is not a directory", root)
	}
	rules := opts.Rules
	if rules == nil {
		rules = Rules()
	}
	skipDirs := make(map[string]bool, len(defaultSkipDirs)+len(opts.SkipDirs))
	for k := range defaultSkipDirs {
		skipDirs[k] = true
	}
	for _, d := range opts.SkipDirs {
		skipDirs[d] = true
	}
	res := &Result{Repo: root}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		kind := KindForPath(path)
		if kind == "" || !d.Type().IsRegular() {
			return nil
		}
		var applicable []Rule
		for _, r := range rules {
			if ruleHandlesKind(r, kind) {
				applicable = append(applicable, r)
			}
		}
		if len(applicable) == 0 {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileSize {
			res.Skips = append(res.Skips, Skip{Path: path, Reason: "larger than the scan limit"})
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304,G122 -- path comes from the operator-selected repo walk
		if err != nil {
			return err
		}
		cur := src
		var fixes []Fix
		for _, r := range applicable {
			out, f, err := r.Apply(path, cur)
			if err != nil {
				res.Skips = append(res.Skips, Skip{Path: path, Reason: fmt.Sprintf("%s: %v", r.ID, err)})
				continue
			}
			if len(f) > 0 {
				for i := range f {
					if f[i].RuleID == "" {
						f[i].RuleID = r.ID
					}
					if f[i].Title == "" {
						f[i].Title = r.Title
					}
				}
				fixes = append(fixes, f...)
				cur = out
			}
		}
		if len(fixes) > 0 {
			res.Files = append(res.Files, FileResult{Path: path, Old: src, New: cur, Fixes: fixes})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("fix: scan %s: %w", root, err)
	}
	sort.SliceStable(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	return res, nil
}

// RelPaths returns the repository-relative path of every changed file, which
// is what a patch header and a PR client need.
func (r *Result) RelPaths() []string {
	out := make([]string, len(r.Files))
	for i, f := range r.Files {
		rel, err := filepath.Rel(r.Repo, f.Path)
		if err != nil {
			rel = f.Path
		}
		out[i] = filepath.ToSlash(rel)
	}
	return out
}
