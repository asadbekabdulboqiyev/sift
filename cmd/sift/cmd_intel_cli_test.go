package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// writeIntelBundle builds and signs a minimal intel bundle for the CLI test.
func writeIntelBundle(t *testing.T, dir string, files map[string][]byte) (archivePath, sigPath, pubHex string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"version": 1, "kind": "sift-intel", "name": "cli-intel"}
	var entries []map[string]any
	for path, body := range files {
		sum := sha256.Sum256(body)
		entries = append(entries, map[string]any{"path": path, "sha256": hex.EncodeToString(sum[:]), "size": len(body)})
	}
	manifest["files"] = entries
	manifestJSON, _ := json.Marshal(manifest)

	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	write := func(name string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.json", manifestJSON)
	for path, body := range files {
		write(path, body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	archivePath = filepath.Join(dir, "intel.tar.zst")
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := map[string]string{"ed25519": hex.EncodeToString(ed25519.Sign(priv, buf.Bytes()))}
	raw, _ := json.Marshal(sig)
	sigPath = archivePath + ".sig"
	if err := os.WriteFile(sigPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return archivePath, sigPath, hex.EncodeToString(pub)
}

func TestIntelImportCLI(t *testing.T) {
	dir := t.TempDir()
	archivePath, _, pubHex := writeIntelBundle(t, dir, map[string][]byte{
		"templates/a.yaml":   []byte("id: a\n"),
		"nvd/nvd_cve-1.json": []byte(`{"results":[]}`),
	})
	dest := filepath.Join(dir, "loaded")
	nvdCache := filepath.Join(dir, "nvd-cache")
	res := runCLIInProcess(t, "intel", "import", "--bundle", archivePath, "--key", pubHex,
		"--dest", dest, "--nvd-cache", nvdCache, "--json")
	if res.code != 0 {
		t.Fatalf("intel import: code %d stderr=%s", res.code, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(dest, "templates", "a.yaml")); err != nil {
		t.Fatalf("template not imported: %v", err)
	}
	if _, err := os.Stat(filepath.Join(nvdCache, "nvd_cve-1.json")); err != nil {
		t.Fatalf("NVD cache not seeded: %v", err)
	}
}

func TestIntelImportCLIRejectsWrongKey(t *testing.T) {
	dir := t.TempDir()
	archivePath, _, _ := writeIntelBundle(t, dir, map[string][]byte{"a.txt": []byte("a")})
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	res := runCLIInProcess(t, "intel", "import", "--bundle", archivePath, "--key", hex.EncodeToString(other),
		"--dest", filepath.Join(dir, "loaded"))
	if res.code == 0 {
		t.Fatal("import with the wrong key succeeded")
	}
}
