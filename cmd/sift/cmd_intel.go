package main

// cmd_intel.go implements `sift intel`:
//
//	import  verify a signed offline intel bundle and load it locally
//
// Bundles carry vulnerability/CVE data and detection templates for air-gapped
// deployments. The archive signature and every file hash are checked before
// anything is written into place.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/intel"
)

func cmdIntel() {
	args := os.Args[2:]
	if len(args) == 0 {
		printIntelGuide()
		return
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "-h", "--help":
		printIntelGuide()
	case "import":
		intelImport(rest)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown intel subcommand %q (use: import)\n", sub)
		exitProcess(2)
	}
}

func printIntelGuide() {
	fmt.Print(`sift intel -- signed offline intelligence bundles

  sift intel import --bundle intel.tar.zst --key <pubkey hex|PEM> [--sig intel.tar.zst.sig]
                    [--dest <dir>] [--nvd-cache <dir>] [--json]

The bundle is a tar.zst archive containing manifest.json (every file with its
SHA-256 and size) plus the payload. The detached .sig file carries the Ed25519
signature over the archive; a bundle that also names an ML-DSA-65 signature is
refused, because this build cannot verify FIPS 204 (it never imports a bundle
with only half of its signatures checked).

  --dest        where the verified payload is extracted
                (default: <SIFT_HOME>/intel/<bundle name>)
  --nvd-cache   seed an NVD cache directory ("nvd/" entries in the bundle)

Nothing here touches the network: an air-gapped host imports by path.
`)
}

// intelPublicKey accepts a hex Ed25519 public key or a key file (hex or PEM).
func intelPublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return loadPublicKey(s)
}

func intelImport(args []string) {
	fs := flag.NewFlagSet("intel import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		bundlePath string
		sigPath    string
		key        string
		dest       string
		nvdCache   string
		asJSON     bool
	)
	fs.StringVar(&bundlePath, "bundle", "", "signed tar.zst bundle (required)")
	fs.StringVar(&sigPath, "sig", "", "detached signature file (default: <bundle>.sig)")
	fs.StringVar(&key, "key", "", "Ed25519 public key: hex, or a PEM/hex key file (required)")
	fs.StringVar(&dest, "dest", "", "destination directory (default: <SIFT_HOME>/intel/<bundle name>)")
	fs.StringVar(&nvdCache, "nvd-cache", "", "copy the bundle's nvd/ entries into this NVD cache directory")
	fs.BoolVar(&asJSON, "json", false, "machine-readable result")
	parseFlags(fs, args)

	if bundlePath == "" || key == "" {
		fatal(fmt.Errorf("intel import: --bundle and --key are required"))
	}
	if sigPath == "" {
		sigPath = bundlePath + ".sig"
	}
	pub, err := intelPublicKey(key)
	if err != nil {
		fatal(fmt.Errorf("intel import: %w", err))
	}
	if dest == "" {
		name := strings.TrimSuffix(filepath.Base(bundlePath), ".tar.zst")
		name = strings.TrimSuffix(name, ".tgz")
		name = strings.TrimSuffix(name, ".zst")
		if name == "" || name == "." {
			name = "bundle"
		}
		dest = filepath.Join(authz.ConfigHome(), "intel", name)
	}

	manifest, err := intel.Import(bundlePath, sigPath, dest, pub)
	if err != nil {
		fatal(err)
	}

	var total int64
	for _, f := range manifest.Files {
		total += f.Size
	}
	seeded := 0
	if nvdCache != "" {
		seeded, err = seedNVDCache(dest, nvdCache, manifest)
		if err != nil {
			fatal(fmt.Errorf("intel import: seed NVD cache: %w", err))
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"name":          manifest.Name,
			"dest":          dest,
			"files":         len(manifest.Files),
			"bytes":         total,
			"nvd_seeded":    seeded,
			"created_at":    manifest.CreatedAt,
			"templates_dir": filepath.Join(dest, "templates"),
		})
		return
	}
	fmt.Printf("Imported %s: %d files, %d bytes -> %s\n", manifest.Name, len(manifest.Files), total, dest)
	if hasPrefixEntry(manifest, "templates/") {
		fmt.Printf("  templates: %s (use: sift templates --templates %s ...)\n", filepath.Join(dest, "templates"), filepath.Join(dest, "templates"))
	}
	if seeded > 0 {
		fmt.Printf("  NVD cache: %d entries seeded into %s\n", seeded, nvdCache)
	}
}

// seedNVDCache copies the bundle's nvd/ entries into an NVD cache directory.
// The NVD service names cache files nvd_<key>.json directly under its cache
// dir, so the bundle's "nvd/" prefix is stripped and only flat names are
// accepted.
func seedNVDCache(dest, cacheDir string, m intel.Manifest) (int, error) {
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return 0, err
	}
	seeded := 0
	for _, f := range m.Files {
		if !strings.HasPrefix(f.Path, "nvd/") {
			continue
		}
		base := strings.TrimPrefix(f.Path, "nvd/")
		if base != filepath.Base(base) || base == "." || base == ".." {
			return seeded, fmt.Errorf("unsafe NVD cache name %q", f.Path)
		}
		raw, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(f.Path))) // #nosec G304 -- verified manifest path under dest.
		if err != nil {
			return seeded, err
		}
		if err := os.WriteFile(filepath.Join(cacheDir, base), raw, 0o600); err != nil { // #nosec G703 -- base is validated as a flat name and cacheDir is operator configuration.
			return seeded, err
		}
		seeded++
	}
	return seeded, nil
}

func hasPrefixEntry(m intel.Manifest, prefix string) bool {
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, prefix) {
			return true
		}
	}
	return false
}
