package translog

// battery_test.go - pins the log's environment default, the "no side effects"
// contract of OpenExisting, and cross-process visibility through Refresh.

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDefaultDirPrefersSiftHome: SIFT_HOME wins; otherwise the log lives under
// ~/.Sift.
func TestDefaultDirPrefersSiftHome(t *testing.T) {
	t.Setenv("SIFT_HOME", "/tmp/sift-home")
	if got := DefaultDir(); got != "/tmp/sift-home" {
		t.Errorf("DefaultDir = %q, want SIFT_HOME", got)
	}
	t.Setenv("SIFT_HOME", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	if got := DefaultDir(); got != filepath.Join(home, ".Sift") {
		t.Errorf("DefaultDir = %q, want %q", got, filepath.Join(home, ".Sift"))
	}
}

// TestOpenExistingNeverCreatesALog: a caller checking transparency must not
// leave an empty log (or a key) behind, and once a log exists it opens with the
// same head.
func TestOpenExistingNeverCreatesALog(t *testing.T) {
	dir := t.TempDir()
	l, ok, err := OpenExisting(dir)
	if l != nil || ok || err != nil {
		t.Fatalf("OpenExisting on an empty dir = %v, %v, %v", l, ok, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("OpenExisting left %d entries behind", len(entries))
	}

	opened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.Append([]byte("entry-1")); err != nil {
		t.Fatal(err)
	}
	again, ok, err := OpenExisting(dir)
	if err != nil || !ok {
		t.Fatalf("OpenExisting on a real log = %v, %v", ok, err)
	}
	if again.Size() != 1 || again.Root() != opened.Root() {
		t.Errorf("reopened log size/root = %d/%v, want 1/%v", again.Size(), again.Root(), opened.Root())
	}
}

// TestRefreshSeesAnotherHandleAppend: a stale handle reports nothing until it
// refreshes, then agrees with the writer on size and root.
func TestRefreshSeesAnotherHandleAppend(t *testing.T) {
	dir := t.TempDir()
	writer, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Append([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if reader.Size() != 0 {
		t.Fatalf("a stale handle already sees %d entries", reader.Size())
	}
	if err := reader.Refresh(); err != nil {
		t.Fatal(err)
	}
	if reader.Size() != 1 || reader.Root() != writer.Root() {
		t.Errorf("after refresh: size %d root %v, want 1 %v", reader.Size(), reader.Root(), writer.Root())
	}

	if _, err := writer.Append([]byte("two")); err != nil {
		t.Fatal(err)
	}
	if err := reader.Refresh(); err != nil {
		t.Fatal(err)
	}
	if reader.Size() != 2 || reader.Root() != writer.Root() {
		t.Errorf("second refresh: size %d root %v, want 2 %v", reader.Size(), reader.Root(), writer.Root())
	}
}
