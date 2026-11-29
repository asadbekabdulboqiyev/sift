package baseline

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// assertPrivateFile enforces the owner-only guarantee for a saved baseline.
// The octal mode is a POSIX property: Windows has no mode bits and Go
// synthesises 0666 for every writable file (0444 when read-only), so asserting
// 0600 there would test an unimplemented property. The world-write bit in that
// synthetic value carries no ACL meaning and is deliberately not asserted on
// Windows. Instead we check the equivalent there: a regular, non-empty file
// the current user can actually open for reading and writing; isolation from
// other users comes from the per-user temp directory's ACL.
func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", path, perm)
		}
		return
	}
	if !info.Mode().IsRegular() {
		t.Errorf("%s mode = %s, want a regular file", path, info.Mode())
	}
	if info.Size() == 0 {
		t.Errorf("%s is empty", path)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open %s read/write: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("close %s: %v", path, err)
	}
}

func TestStoreRoundTripListAndLatest(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	first := signedEnvelope(t)
	secondReport := loadFixture(t)
	secondReport.Name = "second-run"
	second := signReport(t, secondReport)

	if err := store.Save("golden", first); err != nil {
		t.Fatalf("Save golden: %v", err)
	}
	if err := store.Save("candidate", second); err != nil {
		t.Fatalf("Save candidate: %v", err)
	}

	loaded, err := store.Load("golden")
	if err != nil {
		t.Fatalf("Load golden: %v", err)
	}
	if !reflect.DeepEqual(loaded, first) {
		t.Error("loaded envelope differs from saved envelope")
	}
	names, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if want := []string{"candidate", "golden"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("List = %v, want %v", names, want)
	}

	assertPrivateFile(t, filepath.Join(dir, "golden.json"))

	// Force an unambiguous mtime so Latest does not depend on clock resolution.
	older := time.Now().Add(-2 * time.Hour)
	newer := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "candidate.json"), older, older); err != nil {
		t.Fatalf("Chtimes candidate: %v", err)
	}
	if err := os.Chtimes(filepath.Join(dir, "golden.json"), newer, newer); err != nil {
		t.Fatalf("Chtimes golden: %v", err)
	}
	latest, err := store.Latest()
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if latest != "golden" {
		t.Errorf("Latest = %q, want golden", latest)
	}
}

func TestStoreLoadRejectsTamperedFile(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	env := signedEnvelope(t)
	if err := store.Save("golden", env); err != nil {
		t.Fatalf("Save: %v", err)
	}
	path := filepath.Join(dir, "golden.json")
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned temp dir
	if err != nil {
		t.Fatalf("read baseline: %v", err)
	}
	// Same length keeps the JSON valid: only the signed content changes.
	tampered := bytes.Replace(data, []byte(`"name": "quick-test"`), []byte(`"name": "quack-test"`), 1)
	if bytes.Equal(data, tampered) {
		t.Fatal("fixture name not found in baseline file")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write tampered baseline: %v", err)
	}
	if _, err := store.Load("golden"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Load tampered baseline error = %v, want ErrInvalidSignature", err)
	}
}

func TestStoreSaveRejectsUnsignedEnvelope(t *testing.T) {
	store := NewStore(t.TempDir())
	env := &Envelope{Snapshot: FromReport(loadFixture(t))}
	if err := store.Save("unsigned", env); err == nil {
		t.Fatal("Save accepted an unsigned envelope")
	}
	if _, err := os.Stat(filepath.Join(store.dir, "unsigned.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unsigned baseline was written to disk: %v", err)
	}
}

func TestStoreRejectsUnsafeNames(t *testing.T) {
	store := NewStore(t.TempDir())
	env := signedEnvelope(t)
	longName := strings.Repeat("a", maxNameBytes+1)
	for _, name := range []string{"", ".", "..", "../escape", "/abs", "a/b", `a\b`, "a..b", ".hidden", "bad name", longName} {
		t.Run(name, func(t *testing.T) {
			if err := store.Save(name, env); err == nil {
				t.Errorf("Save(%q) succeeded", name)
			}
			if _, err := store.Load(name); err == nil {
				t.Errorf("Load(%q) succeeded", name)
			}
		})
	}
	entries, err := os.ReadDir(store.dir)
	if err == nil && len(entries) != 0 {
		t.Errorf("unsafe names created files: %v", entries)
	}
}

func TestStoreSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	if err := store.Save("golden", signedEnvelope(t)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	link := filepath.Join(dir, "linked.json")
	if err := os.Symlink(filepath.Join(dir, "golden.json"), link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := store.Load("linked"); err == nil {
		t.Error("Load followed a symlink")
	}
	names, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(names) != 1 || names[0] != "golden" {
		t.Errorf("List = %v, want only golden", names)
	}
}

func TestStoreConcurrentSavesLeaveValidEnvelope(t *testing.T) {
	store := NewStore(t.TempDir())
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	seed := FromReport(loadFixture(t))
	const writers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			env := &Envelope{Snapshot: seed}
			env.Snapshot.Name = string(rune('a' + i))
			if err := Sign(env, kp); err != nil {
				errCh <- err
				return
			}
			errCh <- store.Save("concurrent", env)
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Save: %v", err)
		}
	}
	if _, err := store.Load("concurrent"); err != nil {
		t.Fatalf("Load after concurrent writes: %v", err)
	}
	entries, err := os.ReadDir(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("store has %d entries after concurrent writes, want 1", len(entries))
	}
}
