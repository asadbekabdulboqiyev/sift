package translog

// log_time_chain_test.go — audit P2-D regression tests: v2 entries
// authenticate Time via the chain hash; legacy v1 entries (no version
// field, time unauthenticated) still load and verify.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustOpen2(t *testing.T, dir string) *Log {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLogV2TimeTamperDetected(t *testing.T) {
	dir := t.TempDir()
	l := mustOpen2(t, dir)
	if _, err := l.Append([]byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([]byte("second")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "translog.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(lines))
	}
	var e0 entry
	if err := json.Unmarshal([]byte(lines[0]), &e0); err != nil {
		t.Fatal(err)
	}
	if e0.V != entryVersionCurrent {
		t.Fatalf("new entries must be v%d, got v=%d", entryVersionCurrent, e0.V)
	}
	// Tamper ONLY the timestamp: v1 would have accepted this silently.
	e0.Time = "2030-01-01T00:00:00Z"
	tampered, _ := json.Marshal(e0)
	lines[0] = string(tampered)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("log with tampered entry time loaded successfully; want entry-hash mismatch")
	} else if !strings.Contains(err.Error(), "entry hash mismatch") {
		t.Fatalf("error = %v, want entry hash mismatch", err)
	}
}

func TestLogLegacyV1EntriesStillVerify(t *testing.T) {
	dir := t.TempDir()
	_ = mustOpen2(t, dir) // creates key material + empty log file
	path := filepath.Join(dir, "translog.jsonl")

	// Hand-craft a v1 entry exactly as the legacy writer did (no "v" field).
	data := []byte("legacy entry")
	leaf := LeafHash(data)
	e := entry{
		Index:     0,
		Data:      base64.StdEncoding.EncodeToString(data),
		LeafHash:  hex.EncodeToString(leaf[:]),
		EntryHash: chainHash("", 0, leaf),
		Time:      "2026-01-01T00:00:00Z",
	}
	b, _ := json.Marshal(e)
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// l has the empty log in memory; reopen to parse from disk.
	l2 := mustOpen2(t, dir)
	if got := l2.Size(); got != 1 {
		t.Fatalf("legacy log size = %d, want 1", got)
	}
	// Appending after a legacy entry chains v2 onto the v1 tip.
	if _, err := l2.Append([]byte("new entry")); err != nil {
		t.Fatal(err)
	}
	l3 := mustOpen2(t, dir)
	if got := l3.Size(); got != 2 {
		t.Fatalf("mixed-version log size = %d, want 2", got)
	}
}
