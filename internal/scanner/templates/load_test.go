package templates

// load_test.go pins the two loading contracts: a single named file is strict
// (an unparseable template is an error), while a directory is best-effort
// (unparseable templates are reported as skipped and everything else still
// runs). The public nuclei corpus always contains templates this engine does
// not support, and one bad file must not disable a whole run.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const loadValidTemplate = `id: load-test-%s
info:
  name: Load test %s
  severity: info
requests:
  - path: /health
    matchers:
      - type: status
        status: [200]
`

const loadInvalidTemplate = `id: load-test-invalid
info:
  name: Invalid
  severity: info
http:
  - method: GET
`

func writeLoadTemplate(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestLoadDirectorySkipsUnparseable(t *testing.T) {
	dir := t.TempDir()
	writeLoadTemplate(t, dir, "a.yaml", strings.ReplaceAll(loadValidTemplate, "%s", "a"))
	writeLoadTemplate(t, dir, "b.yaml", loadInvalidTemplate)
	writeLoadTemplate(t, dir, "c.yml", strings.ReplaceAll(loadValidTemplate, "%s", "c"))

	loaded, skipped, err := Load(dir)
	if err != nil {
		t.Fatalf("Load(%s): %v", dir, err)
	}
	if len(loaded) != 2 {
		t.Fatalf("loaded %d templates, want 2", len(loaded))
	}
	if len(skipped) != 1 {
		t.Fatalf("skipped %d templates, want 1 (%v)", len(skipped), skipped)
	}
	if !strings.Contains(skipped[0].Error(), "b.yaml") {
		t.Errorf("skipped error does not name the file: %v", skipped[0])
	}
	if loaded[0].ID != "load-test-a" || loaded[1].ID != "load-test-c" {
		t.Errorf("loaded ids = %q, %q; want sorted a, c", loaded[0].ID, loaded[1].ID)
	}
}

func TestLoadSingleFileIsStrict(t *testing.T) {
	path := writeLoadTemplate(t, t.TempDir(), "bad.yaml", loadInvalidTemplate)
	if _, _, err := Load(path); err == nil {
		t.Fatal("a single unparseable template must be an error")
	}
}

func TestLoadDirectoryAllInvalidIsAnError(t *testing.T) {
	dir := t.TempDir()
	writeLoadTemplate(t, dir, "bad.yaml", loadInvalidTemplate)

	loaded, skipped, err := Load(dir)
	if err == nil {
		t.Fatal("a directory where nothing parses must be an error")
	}
	if len(loaded) != 0 || len(skipped) != 1 {
		t.Fatalf("got %d loaded, %d skipped; want 0 and 1", len(loaded), len(skipped))
	}
}

func TestLoadDuplicateIDIsFatal(t *testing.T) {
	dir := t.TempDir()
	writeLoadTemplate(t, dir, "one.yaml", strings.ReplaceAll(loadValidTemplate, "%s", "dup"))
	writeLoadTemplate(t, dir, "two.yaml", strings.ReplaceAll(loadValidTemplate, "%s", "dup"))

	if _, _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Fatalf("duplicate ids must be fatal, got %v", err)
	}
}

func TestLoadMissingPath(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("a missing path must be an error")
	}
}
