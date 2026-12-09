package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Load reads one template file or every *.yaml/*.yml file under a directory
// (sorted by path for deterministic order).
//
// A single file is strict: any parse error is returned. A directory is
// best-effort: an unparseable template is returned in skipped (path and
// reason) so the caller can report it, while every other template still runs.
// The public nuclei corpus always contains templates this engine does not
// support, and one bad file must not disable a whole run. Duplicate ids stay
// fatal in both modes: they make the result ambiguous. A directory where
// nothing parses is an error.
func Load(path string) (loaded []Template, skipped []error, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("templates: %w", err)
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
			return nil, nil, fmt.Errorf("templates: walk %s: %w", path, err)
		}
		sort.Strings(files)
	} else {
		files = []string{path}
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("templates: no .yaml/.yml template files under %s", path)
	}
	var out []Template
	var bad []error
	seen := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Clean(f)) // #nosec G304 -- operator-supplied template path, CLI surface
		if err != nil {
			return nil, nil, fmt.Errorf("templates: read %s: %w", f, err)
		}
		t, err := Parse(data)
		if err != nil {
			if info.IsDir() {
				bad = append(bad, fmt.Errorf("%s: %w", f, err))
				continue
			}
			return nil, nil, fmt.Errorf("templates: %s: %w", f, err)
		}
		if prev, dup := seen[t.ID]; dup {
			return nil, nil, fmt.Errorf("templates: duplicate id %q in %s and %s", t.ID, prev, f)
		}
		seen[t.ID] = f
		out = append(out, t)
	}
	if len(out) == 0 {
		if len(bad) > 0 {
			return nil, bad, fmt.Errorf("templates: no parseable template under %s (%d skipped)", path, len(bad))
		}
		return nil, nil, fmt.Errorf("templates: no templates under %s", path)
	}
	return out, bad, nil
}
