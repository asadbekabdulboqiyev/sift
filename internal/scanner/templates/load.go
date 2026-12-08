package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Load reads one template file or every *.yaml/*.yml file under a
// directory (sorted by path for deterministic order).
func Load(path string) ([]Template, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("templates: %w", err)
	}
	var files []string
	if info.IsDir() {
		err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("templates: walk %s: %w", path, err)
		}
		sort.Strings(files)
	} else {
		files = []string{path}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("templates: no .yaml/.yml template files under %s", path)
	}
	var out []Template
	seen := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Clean(f)) // #nosec G304 -- operator-supplied template path, CLI surface
		if err != nil {
			return nil, fmt.Errorf("templates: read %s: %w", f, err)
		}
		t, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("templates: %s: %w", f, err)
		}
		if prev, dup := seen[t.ID]; dup {
			return nil, fmt.Errorf("templates: duplicate id %q in %s and %s", t.ID, prev, f)
		}
		seen[t.ID] = f
		out = append(out, t)
	}
	return out, nil
}
