package intel

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// entry is one archive member.
type entry struct {
	name string
	body []byte
	typ  byte // 0 = regular file
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func manifestFor(name string, files map[string][]byte) Manifest {
	m := Manifest{Version: 1, Kind: "sift-intel", Name: name}
	for path, body := range files {
		sum := sha256.Sum256(body)
		m.Files = append(m.Files, FileEntry{Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))})
	}
	return m
}

// writeBundle builds a tar.zst archive with manifest.json first, signs it, and
// returns the two paths.
func writeBundle(t *testing.T, dir string, m Manifest, entries []entry, priv ed25519.PrivateKey, sig SignatureFile) (archivePath, sigPath string) {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	manifestJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	all := append([]entry{{name: "manifest.json", body: manifestJSON}}, entries...)
	for _, e := range all {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.typ != 0 {
			hdr = &tar.Header{Name: e.name, Mode: 0o777, Typeflag: e.typ}
			if e.typ == tar.TypeSymlink {
				hdr.Linkname = "manifest.json"
			}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typ == 0 || e.typ == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if sig.Ed25519 == "" {
		sig.Ed25519 = hex.EncodeToString(ed25519.Sign(priv, buf.Bytes()))
	}
	archivePath = filepath.Join(dir, "intel.tar.zst")
	sigPath = archivePath + ".sig"
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return archivePath, sigPath
}

func TestImportVerifiedBundle(t *testing.T) {
	pub, priv := newKey(t)
	dir := t.TempDir()
	files := map[string][]byte{
		"templates/example.yaml": []byte("id: example\ninfo:\n  name: Example\n"),
		"nvd/nvd_cve-2021.json":  []byte(`{"fetched_at":"2026-01-01T00:00:00Z","results":[]}`),
	}
	m := manifestFor("corp-intel", files)
	var entries []entry
	for path, body := range files {
		entries = append(entries, entry{name: path, body: body})
	}
	archivePath, sigPath := writeBundle(t, dir, m, entries, priv, SignatureFile{})

	dest := filepath.Join(dir, "imported")
	got, err := Import(archivePath, sigPath, dest, pub)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if got.Name != "corp-intel" || len(got.Files) != 2 {
		t.Fatalf("manifest = %+v", got)
	}
	raw, err := os.ReadFile(filepath.Join(dest, "templates", "example.yaml"))
	if err != nil || string(raw) != string(files["templates/example.yaml"]) {
		t.Fatalf("extracted template: %q %v", raw, err)
	}

	// Importing over an existing destination is refused.
	if _, err := Import(archivePath, sigPath, dest, pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second import = %v, want ErrInvalid", err)
	}
}

func TestImportRejectsWrongKey(t *testing.T) {
	_, priv := newKey(t)
	otherPub, _ := newKey(t)
	dir := t.TempDir()
	m := manifestFor("x", map[string][]byte{"a.txt": []byte("a")})
	archivePath, sigPath := writeBundle(t, dir, m, []entry{{name: "a.txt", body: []byte("a")}}, priv, SignatureFile{})
	if _, err := Import(archivePath, sigPath, filepath.Join(dir, "out"), otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("import with wrong key = %v, want ErrInvalid", err)
	}
}

func TestImportRejectsPQSignatureItCannotVerify(t *testing.T) {
	pub, priv := newKey(t)
	dir := t.TempDir()
	m := manifestFor("x", map[string][]byte{"a.txt": []byte("a")})
	archivePath, sigPath := writeBundle(t, dir, m, []entry{{name: "a.txt", body: []byte("a")}}, priv, SignatureFile{MLDSA65: "abcd"})
	_, err := Import(archivePath, sigPath, filepath.Join(dir, "out"), pub)
	if !errors.Is(err, ErrInvalid) || !bytes.Contains([]byte(err.Error()), []byte("ML-DSA-65")) {
		t.Fatalf("PQ-signed bundle = %v, want a clear ML-DSA refusal", err)
	}
}

func TestImportRejectsTamperedContent(t *testing.T) {
	pub, priv := newKey(t)
	dir := t.TempDir()
	orig := []byte("trusted template")
	m := manifestFor("x", map[string][]byte{"t.yaml": orig})
	// The archive carries different bytes than the manifest hashes.
	archivePath, sigPath := writeBundle(t, dir, m, []entry{{name: "t.yaml", body: []byte("evil template")}}, priv, SignatureFile{})
	if _, err := Import(archivePath, sigPath, filepath.Join(dir, "out"), pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered content = %v, want ErrInvalid", err)
	}
}

func TestImportRejectsUnlistedFile(t *testing.T) {
	pub, priv := newKey(t)
	dir := t.TempDir()
	m := manifestFor("x", map[string][]byte{"a.txt": []byte("a")})
	entries := []entry{
		{name: "a.txt", body: []byte("a")},
		{name: "smuggled.txt", body: []byte("s")},
	}
	archivePath, sigPath := writeBundle(t, dir, m, entries, priv, SignatureFile{})
	if _, err := Import(archivePath, sigPath, filepath.Join(dir, "out"), pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlisted file = %v, want ErrInvalid", err)
	}
}

func TestImportRejectsUnsafeEntries(t *testing.T) {
	pub, priv := newKey(t)
	for name, entries := range map[string][]entry{
		"traversal": {{name: "../evil.txt", body: []byte("x")}},
		"absolute":  {{name: "/etc/evil", body: []byte("x")}},
		"symlink":   {{name: "link", typ: tar.TypeSymlink}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			m := manifestFor("x", nil)
			archivePath, sigPath := writeBundle(t, dir, m, entries, priv, SignatureFile{})
			if _, err := Import(archivePath, sigPath, filepath.Join(dir, "out"), pub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s entry = %v, want ErrInvalid", name, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
				t.Fatal("traversal entry escaped the destination")
			}
		})
	}
}

func TestParseSignature(t *testing.T) {
	if _, err := ParseSignature([]byte(`{"ed25519":"ab"}`)); err != nil {
		t.Fatalf("valid signature file: %v", err)
	}
	if _, err := ParseSignature([]byte(`{}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty signature = %v, want ErrInvalid", err)
	}
	if _, err := ParseSignature([]byte(`{"ed25519":"ab","extra":1}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field = %v, want ErrInvalid", err)
	}
}
