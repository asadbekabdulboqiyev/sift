package support

// bundle.go - the secret-scrubbed support bundle.
//
// Every file passes through the Scrubber before it reaches the archive: a
// support bundle leaves the customer's network, so a private key, a bearer
// token, a password or a card number in it is a breach. Over-redaction is
// acceptable; a leaked secret is not. The scrubber is regex-based and
// deterministic - no model decides what a secret is.

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// BundleFormat is the manifest tag.
const BundleFormat = "sift-support-bundle/v1"

// SystemInfo is the platform summary written to system.json.
type SystemInfo struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	GoVersion string `json:"go_version"`
	Hostname  string `json:"hostname,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
}

// System collects the platform facts (best effort, never an error).
func System() SystemInfo {
	info := SystemInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, GoVersion: runtime.Version()}
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(raw))
	}
	return info
}

// BundleFile is one file to include.
type BundleFile struct {
	Name    string
	Content []byte
	Mode    int64
}

// BundleInput is everything the bundle collects.
type BundleInput struct {
	Now    time.Time
	System SystemInfo
	Files  []BundleFile
}

// ManifestEntry records one scrubbed file.
type ManifestEntry struct {
	Name   string `json:"name"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// BundleManifest is written as manifest.json inside the archive.
type BundleManifest struct {
	Format     string          `json:"format"`
	CreatedAt  string          `json:"created_at"`
	System     SystemInfo      `json:"system"`
	Files      []ManifestEntry `json:"files"`
	Redactions int             `json:"redactions"`
}

// Scrubber counts the secrets it removed.
type Scrubber struct{ count int }

// NewScrubber returns a scrubber.
func NewScrubber() *Scrubber { return &Scrubber{} }

// Replacements is the number of redactions so far.
func (s *Scrubber) Replacements() int { return s.count }

var (
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	bearerRe     = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	assignedRe   = regexp.MustCompile(`(?i)((?:api[_-]?key|apikey|secret|token|password|passwd|pwd|authorization)["']?\s*[:=]\s*["']?)([^\s"',;}]{4,})`)
	emailRe      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	panRe        = regexp.MustCompile(`\b[0-9][0-9 -]{11,20}[0-9]\b`)
	longHexRe    = regexp.MustCompile(`\b[0-9a-fA-F]{128}\b`)
)

// apply replaces every match and counts them.
func (s *Scrubber) apply(re *regexp.Regexp, text, repl string) string {
	if n := len(re.FindAllString(text, -1)); n > 0 {
		s.count += n
		return re.ReplaceAllString(text, repl)
	}
	return text
}

// Scrub removes secrets and PII from text.
func (s *Scrubber) Scrub(text string) string {
	text = s.apply(privateKeyRe, text, "[REDACTED PRIVATE KEY]")
	text = s.apply(bearerRe, text, "${1}[REDACTED]")
	text = s.apply(assignedRe, text, "${1}[REDACTED]")
	text = s.apply(emailRe, text, "[REDACTED-EMAIL]")
	text = s.apply(longHexRe, text, "[REDACTED-HEX-KEY]")
	return s.scrubPANs(text)
}

// scrubPANs redacts only digit runs that pass the Luhn check, so arbitrary
// counters stay readable while card numbers never do.
func (s *Scrubber) scrubPANs(text string) string {
	return panRe.ReplaceAllStringFunc(text, func(m string) string {
		digits := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if luhn(digits) {
			s.count++
			return "[REDACTED-PAN]"
		}
		return m
	})
}

// luhn validates a card number.
func luhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// validBundleName rejects absolute, traversal and NUL names.
func validBundleName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return filepath.ToSlash(filepath.Clean(name)) == name
}

// BundleFilename is the timestamped archive name.
func BundleFilename(now time.Time) string {
	return "sift-support-" + now.UTC().Format("20060102T150405Z") + ".tar.gz"
}

// WriteBundle writes the gzipped tar and returns its manifest. Every file is
// scrubbed before it is written.
func WriteBundle(w io.Writer, in BundleInput) (*BundleManifest, error) {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	scr := NewScrubber()
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	manifest := &BundleManifest{Format: BundleFormat, CreatedAt: in.Now.UTC().Format(time.RFC3339), System: in.System}

	writeRaw := func(name string, content []byte, mode int64) error {
		if !validBundleName(name) {
			return fmt.Errorf("support bundle: invalid file name %q", name)
		}
		hdr := &tar.Header{Name: name, Mode: mode, Size: int64(len(content)), ModTime: in.Now.UTC()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(content)
		return err
	}
	add := func(name string, content []byte, mode int64) error {
		clean := []byte(scr.Scrub(string(content)))
		if err := writeRaw(name, clean, mode); err != nil {
			return err
		}
		sum := sha256.Sum256(clean)
		manifest.Files = append(manifest.Files, ManifestEntry{Name: name, Bytes: len(clean), SHA256: hex.EncodeToString(sum[:])})
		return nil
	}

	sysJSON, err := json.MarshalIndent(in.System, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := add("system.json", sysJSON, 0o600); err != nil {
		return nil, err
	}
	for _, f := range in.Files {
		mode := f.Mode
		if mode == 0 {
			mode = 0o600
		}
		if err := add(f.Name, f.Content, mode); err != nil {
			return nil, err
		}
	}
	manifest.Redactions = scr.Replacements()
	manJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	// Written last and directly: it cannot list itself.
	if err := writeRaw("manifest.json", manJSON, 0o600); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return manifest, gz.Close()
}
