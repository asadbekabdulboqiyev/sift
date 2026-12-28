// Package intel imports signed offline intelligence bundles: vulnerability /
// CVE data and detection templates shipped as one archive and verified
// without network access, for air-gapped deployments.
//
// A bundle is a tar.zst archive plus a detached signature file. The archive
// must contain a manifest.json that lists every other file with its SHA-256 and
// size; import verifies the archive signature first, then each extracted file
// against the manifest, so a tampered entry is refused even if the archive
// signature were somehow bypassed.
//
// Signature policy (fail closed):
//   - an Ed25519 signature is required and verified;
//   - an ML-DSA-65 signature field, when present, must also be verifiable.
//     This build has no FIPS 204 implementation, so a PQ-signed bundle is
//     refused with an explanation instead of being imported with half its
//     signatures checked.
package intel

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Limits bound a hostile or corrupt bundle: import must not fill the disk
// before it can verify anything.
const (
	MaxArchiveBytes = 512 << 20 // 512 MiB compressed
	MaxTotalBytes   = 2 << 30   // 2 GiB extracted
	MaxFileBytes    = 256 << 20 // per file
	MaxFiles        = 8192
)

// ErrInvalid is the sentinel wrapped by every refusal.
var ErrInvalid = errors.New("intel: invalid bundle")

// FileEntry is one manifest entry.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the bundle's table of contents, itself inside the signed
// archive.
type Manifest struct {
	Version   int         `json:"version"`
	Kind      string      `json:"kind"` // must be "sift-intel"
	Name      string      `json:"name"`
	CreatedAt string      `json:"created_at,omitempty"`
	Files     []FileEntry `json:"files"`
}

// SignatureFile is the detached .sig JSON document.
type SignatureFile struct {
	// Ed25519 is the hex signature over the archive bytes.
	Ed25519 string `json:"ed25519"`
	// MLDSA65 is the optional post-quantum signature. It is never ignored.
	MLDSA65 string `json:"mldsa65,omitempty"`
}

// ParseSignature reads a detached signature file.
func ParseSignature(raw []byte) (SignatureFile, error) {
	var sig SignatureFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return SignatureFile{}, fmt.Errorf("%w: parse signature file: %v", ErrInvalid, err)
	}
	if sig.Ed25519 == "" {
		return SignatureFile{}, fmt.Errorf("%w: signature file has no ed25519 signature", ErrInvalid)
	}
	return sig, nil
}

// VerifyArchive checks the detached signature over archive. A present ML-DSA
// signature makes the bundle unverifiable in this build, which is a refusal,
// not a warning.
func VerifyArchive(archive []byte, sig SignatureFile, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no Ed25519 public key", ErrInvalid)
	}
	if sig.MLDSA65 != "" {
		return fmt.Errorf("%w: the bundle carries an ML-DSA-65 signature and this build has no FIPS 204 verifier; refusing instead of checking only Ed25519", ErrInvalid)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(sig.Ed25519))
	if err != nil {
		return fmt.Errorf("%w: ed25519 signature is not hex", ErrInvalid)
	}
	if !ed25519.Verify(pub, archive, raw) {
		return fmt.Errorf("%w: ed25519 signature does not verify", ErrInvalid)
	}
	return nil
}

// safeEntryName validates an archive path: relative, local, cleaned, and not
// a manifest path.
func safeEntryName(name string) (string, error) {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return "", fmt.Errorf("%w: unsafe path %q", ErrInvalid, name)
	}
	if !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", fmt.Errorf("%w: unsafe path %q", ErrInvalid, name)
	}
	return clean, nil
}

// Import verifies archivePath against sigPath with pub and extracts it into
// dest. dest must not exist; extraction happens in a sibling temp directory
// that is renamed into place only after every file verified.
func Import(archivePath, sigPath string, dest string, pub ed25519.PublicKey) (Manifest, error) {
	if dest == "" {
		return Manifest{}, fmt.Errorf("%w: empty destination", ErrInvalid)
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if info.Size() > MaxArchiveBytes {
		return Manifest{}, fmt.Errorf("%w: archive is %d bytes (limit %d)", ErrInvalid, info.Size(), MaxArchiveBytes)
	}
	archive, err := os.ReadFile(filepath.Clean(archivePath)) // #nosec G304 -- operator-selected bundle.
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	sigRaw, err := os.ReadFile(filepath.Clean(sigPath)) // #nosec G304 -- operator-selected signature.
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	sig, err := ParseSignature(sigRaw)
	if err != nil {
		return Manifest{}, err
	}
	if err := VerifyArchive(archive, sig, pub); err != nil {
		return Manifest{}, err
	}

	if _, err := os.Stat(dest); err == nil {
		return Manifest{}, fmt.Errorf("%w: destination %s already exists", ErrInvalid, dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return Manifest{}, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".intel-import-*")
	if err != nil {
		return Manifest{}, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()

	if err := extract(archive, tmp); err != nil {
		return Manifest{}, err
	}
	manifest, err := verifyTree(tmp)
	if err != nil {
		return Manifest{}, err
	}
	// #nosec G302 -- tmp is the extraction directory, not a secret file; files inside are 0600.
	if err := os.Chmod(tmp, 0o750); err != nil {
		return Manifest{}, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return Manifest{}, err
	}
	ok = true
	return manifest, nil
}

// extract unpacks regular files and directories only, enforcing the size and
// count limits.
func extract(archive []byte, dir string) error {
	zr, err := zstd.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("%w: zstd: %v", ErrInvalid, err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	var (
		files int
		total int64
	)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: tar: %v", ErrInvalid, err)
		}
		name, err := safeEntryName(hdr.Name)
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			// #nosec G703 -- target is filepath.Join(temp root, a path safeEntryName cleaned and made local).
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			files++
			if files > MaxFiles {
				return fmt.Errorf("%w: more than %d files", ErrInvalid, MaxFiles)
			}
			if hdr.Size < 0 || hdr.Size > MaxFileBytes {
				return fmt.Errorf("%w: %s is %d bytes (limit %d)", ErrInvalid, name, hdr.Size, MaxFileBytes)
			}
			total += hdr.Size
			if total > MaxTotalBytes {
				return fmt.Errorf("%w: extracted size exceeds %d bytes", ErrInvalid, MaxTotalBytes)
			}
			if err := writeEntry(target, io.LimitReader(tr, MaxFileBytes+1)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %s has unsupported type %q (only regular files and directories)", ErrInvalid, name, hdr.Typeflag)
		}
	}
}

func writeEntry(target string, r io.Reader) error {
	// #nosec G703 -- target is filepath.Join(temp root, a path safeEntryName cleaned and made local).
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 G703 -- target is the cleaned archive path under the temp root.
	if err != nil {
		return err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > MaxFileBytes {
		return fmt.Errorf("%w: entry exceeds %d bytes", ErrInvalid, MaxFileBytes)
	}
	return nil
}

// verifyTree reads manifest.json from dir and checks that every manifest entry
// is present with the right size and hash, and that nothing unlisted was
// extracted.
func verifyTree(dir string) (Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- fixed name under the temp root.
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: no manifest.json in the archive", ErrInvalid)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: parse manifest: %v", ErrInvalid, err)
	}
	if m.Version != 1 || m.Kind != "sift-intel" || m.Name == "" {
		return Manifest{}, fmt.Errorf("%w: manifest version=%d kind=%q name=%q", ErrInvalid, m.Version, m.Kind, m.Name)
	}
	listed := map[string]bool{"manifest.json": true}
	for _, e := range m.Files {
		name, err := safeEntryName(e.Path)
		if err != nil {
			return Manifest{}, err
		}
		if listed[name] {
			return Manifest{}, fmt.Errorf("%w: duplicate manifest entry %q", ErrInvalid, name)
		}
		listed[name] = true
		sum, size, err := hashFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return Manifest{}, fmt.Errorf("%w: manifest lists %q: %v", ErrInvalid, name, err)
		}
		if size != e.Size {
			return Manifest{}, fmt.Errorf("%w: %q is %d bytes, manifest says %d", ErrInvalid, name, size, e.Size)
		}
		if !strings.EqualFold(sum, e.SHA256) {
			return Manifest{}, fmt.Errorf("%w: %q sha256 mismatch", ErrInvalid, name)
		}
	}
	// Walk the extracted tree: any file not listed in the manifest is refused.
	err = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if !listed[filepath.ToSlash(rel)] {
			return fmt.Errorf("%w: %q is not listed in the manifest", ErrInvalid, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- path is a verified manifest entry under the temp root.
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
