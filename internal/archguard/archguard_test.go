// Package archguard holds architecture ratchet tests: golden snapshots of
// structural facts that must not change silently. To accept an intentional
// change, regenerate the edges file deliberately:
//
//	go list -f '{{.ImportPath}}|{{join .Imports ","}}' ./... | <filter internal imports> > internal/archguard/testdata/import-edges.txt
//
// and explain the new edge in the commit/PR description. The ratchet
// exists because new import edges are how god packages grow back
// (audit W1/W5, 2026-12-08).
package archguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const modulePrefix = "github.com/asadbekabdulboqiyev/sift"

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate archguard_test.go")
	}
	// internal/archguard/archguard_test.go -> repo root is ../..
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func currentEdges(t *testing.T, root string) map[string]bool {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	cmd := exec.Command("go", "list", "-f", "{{.ImportPath}}|{{join .Imports \",\"}}", "./...")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed: %v", err)
	}
	edges := map[string]bool{}
	// Normalize CRLF: on Windows the golden file may be checked out with
	// CRLF line endings while `go list` output here is LF; without this
	// every golden line carries a trailing \r and the whole DAG reads as
	// changed (239 added / 239 removed on windows-latest, 2026-12-08).
	for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n")), "\n") {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		src, imps := parts[0], parts[1]
		for _, dst := range strings.Split(imps, ",") {
			if dst == modulePrefix || strings.HasPrefix(dst, modulePrefix+"/") {
				edges[src+" -> "+dst] = true
			}
		}
	}
	return edges
}

func TestImportEdgesMatchGolden(t *testing.T) {
	root := repoRoot(t)
	goldenBytes, err := os.ReadFile(filepath.Join(root, "internal", "archguard", "testdata", "import-edges.txt"))
	if err != nil {
		t.Fatal(err)
	}
	golden := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(goldenBytes), "\r\n", "\n")), "\n") {
		if l != "" {
			golden[l] = true
		}
	}
	current := currentEdges(t, root)

	var added, removed []string
	for e := range current {
		if !golden[e] {
			added = append(added, e)
		}
	}
	for e := range golden {
		if !current[e] {
			removed = append(removed, e)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	if len(added) > 0 || len(removed) > 0 {
		t.Fatalf("import DAG changed (%d added, %d removed).\nNew edges (first 20): %v\nRemoved edges (first 20): %v\nIf intentional: regenerate testdata/import-edges.txt and explain the new dependency in the commit.", len(added), len(removed), firstN(added, 20), firstN(removed, 20))
	}
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}
