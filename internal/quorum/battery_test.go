package quorum

// battery_test.go - pins the officer registry contract: a file is read
// strictly (unknown fields are an error, at least one officer is required),
// the paths honor the environment, and Open is a no-op when quorum is not
// configured.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func officerKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(pub)
}

func writeOfficersFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "officers.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadOfficersValidatesTheFile: every malformed registry is a named error,
// never an empty officer list.
func TestLoadOfficersValidatesTheFile(t *testing.T) {
	if _, _, err := LoadOfficers(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("a missing officer file was accepted")
	}

	bad := writeOfficersFile(t, `{`)
	if _, _, err := LoadOfficers(bad); err == nil || !strings.Contains(err.Error(), "parse officer file") {
		t.Errorf("malformed JSON error = %v", err)
	}

	unknown := writeOfficersFile(t, `{"threshold":1,"officers":[{"id":"a","public_key":"aa"}],"extra":true}`)
	if _, _, err := LoadOfficers(unknown); err == nil {
		t.Error("an unknown field was silently accepted")
	}

	empty := writeOfficersFile(t, `{"threshold":1,"officers":[]}`)
	if _, _, err := LoadOfficers(empty); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty officer list error = %v, want ErrInvalid", err)
	}

	ok := writeOfficersFile(t, `{"threshold":2,"officers":[{"id":"alice","public_key":"`+officerKey(t)+`"},{"id":"bob","public_key":"`+officerKey(t)+`"}]}`)
	officers, threshold, err := LoadOfficers(ok)
	if err != nil {
		t.Fatalf("LoadOfficers: %v", err)
	}
	if len(officers) != 2 || threshold != 2 || officers[0].ID != "alice" {
		t.Errorf("officers = %+v, threshold = %d", officers, threshold)
	}
}

// TestPathsFromEnvironment: the env overrides are trimmed and the base
// directory is only a fallback.
func TestPathsFromEnvironment(t *testing.T) {
	base := "/srv/sift"
	t.Setenv("SIFT_QUORUM_DIR", " /var/lib/quorum ")
	t.Setenv("SIFT_QUORUM_OFFICERS", "/etc/officers.json")
	dir, file := Paths(base)
	if dir != "/var/lib/quorum" || file != "/etc/officers.json" {
		t.Errorf("Paths with env = %q, %q", dir, file)
	}

	t.Setenv("SIFT_QUORUM_DIR", "")
	t.Setenv("SIFT_QUORUM_OFFICERS", "  ")
	dir, file = Paths(base)
	if dir != filepath.Join(base, "quorum") || file != filepath.Join(base, "quorum-officers.json") {
		t.Errorf("Paths fallback = %q, %q", dir, file)
	}
}

// TestOpenIsNotConfiguredWithoutRegistry: a missing registry means quorum is
// not in force - and Open must not create the store as a side effect.
func TestOpenIsNotConfiguredWithoutRegistry(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "quorum")
	officers := filepath.Join(root, "quorum-officers.json")

	svc, configured, err := Open(store, officers)
	if svc != nil || configured || err != nil {
		t.Fatalf("Open without a registry = %v, %v, %v", svc, configured, err)
	}
	if _, statErr := os.Stat(store); !errors.Is(statErr, os.ErrNotExist) {
		t.Error("Open created the quorum store without a registry")
	}

	if err := os.WriteFile(officers, []byte(`{"threshold":1,"officers":[{"id":"alice","public_key":"`+officerKey(t)+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, configured, err = Open(store, officers)
	if err != nil || !configured || svc == nil {
		t.Fatalf("Open with a registry = %v, %v, %v", svc, configured, err)
	}
}
