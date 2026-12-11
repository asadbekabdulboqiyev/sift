package archguard

// docs_links_test.go - the documentation is part of the product: a relative
// link that no longer resolves is a broken guide. Every markdown file in the
// repo is checked, not just README.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var markdownLinkRE = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)

// TestDocsRelativeLinksResolve walks every .md file and requires each relative
// link target (fragment stripped) to exist.
func TestDocsRelativeLinksResolve(t *testing.T) {
	root := repoRoot(t)
	total := 0
	var bad []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		data, err := os.ReadFile(p) // #nosec G304 -- repo file found by WalkDir
		if err != nil {
			return nil
		}
		for _, m := range markdownLinkRE.FindAllStringSubmatch(string(data), -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "tel:") ||
				strings.HasPrefix(target, "#") {
				continue
			}
			if i := strings.IndexByte(target, '#'); i >= 0 {
				target = target[:i]
			}
			if target == "" {
				continue
			}
			total++
			resolved := filepath.Join(filepath.Dir(p), filepath.FromSlash(target))
			if _, statErr := os.Stat(resolved); statErr != nil {
				rel, _ := filepath.Rel(root, p)
				bad = append(bad, rel+" -> "+m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if total == 0 {
		t.Fatal("no relative markdown links found; the check would be vacuous")
	}
	for _, b := range bad {
		t.Errorf("broken relative link: %s", b)
	}
}
