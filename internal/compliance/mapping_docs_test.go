package compliance

// mapping_docs_test.go - the mapping documents are generated, so they cannot
// drift from the profiles silently.

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMappingDocsAreCurrent regenerates docs/*-MAPPING.md in check mode: it
// fails when a control was added, renamed or removed without updating the
// committed document.
func TestMappingDocsAreCurrent(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	cmd := exec.Command("go", "run", "scripts/compliance-docs-tool.go", "--check")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mapping docs are stale: %v\n%s\nrun: go run scripts/compliance-docs-tool.go", err, out)
	}
}
