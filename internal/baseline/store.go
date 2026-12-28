package baseline

// store.go — filesystem storage for signed baselines.
//
// Names are validated before they ever touch a path, and every envelope is
// verified on read. Writes are atomic and mode 0600 via the shared publisher,
// so a reader cannot observe a half-written or world-readable baseline.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/shared"
)

const (
	baselineExtension = ".json"
	maxNameBytes      = 128
	// maxEnvelopeBytes bounds signed baselines on both write and read. A
	// snapshot is a few KiB; anything larger is hostile or malformed input.
	// Source reports use report.LoadReport's separate, larger limit because a
	// long soak run can legitimately produce a large timeline.
	maxEnvelopeBytes int64 = 8 << 20
)

// Store reads and writes signed baselines in one directory.
type Store struct {
	dir string
}

// NewStore creates a store rooted at dir. An empty path means the current
// directory, which keeps all subsequent operations inside one predictable root.
func NewStore(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	return &Store{dir: filepath.Clean(dir)}
}

// ValidateName rejects anything that could escape the store directory.
// Only [A-Za-z0-9._-] is allowed, `..` is forbidden, and hidden/empty names
// are rejected so list output cannot be confused by dotfiles.
func ValidateName(name string) error {
	if name == "" || len(name) > maxNameBytes {
		return fmt.Errorf("baseline: name must be 1-%d characters", maxNameBytes)
	}
	if strings.Contains(name, "..") || strings.HasPrefix(name, ".") {
		return fmt.Errorf("baseline: invalid name %q (path traversal is not allowed)", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			continue
		default:
			return fmt.Errorf("baseline: invalid name %q (allowed: letters, digits, '.', '_', '-')", name)
		}
	}
	return nil
}

// path joins a validated name with the store root.
func (s *Store) path(name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, name+baselineExtension), nil
}

// Save verifies and atomically publishes an envelope. Unsigned or tampered
// envelopes are never written: a baseline file must always be self-verifying.
func (s *Store) Save(name string, env *Envelope) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	if err := Verify(env); err != nil {
		return fmt.Errorf("baseline: refusing to save invalid envelope: %w", err)
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("baseline: encode envelope: %w", err)
	}
	data = append(data, '\n')
	// Keep Save and Load limits equal: an envelope written here must always
	// be readable back later, regardless of how large the source report was.
	if int64(len(data)) > maxEnvelopeBytes {
		return fmt.Errorf("baseline: envelope for %s exceeds %d byte limit", name, maxEnvelopeBytes)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("baseline: create store directory: %w", err)
	}
	if err := shared.Write(path, data, 0o600, shared.WithDirSync(true)); err != nil {
		return fmt.Errorf("baseline: publish %s: %w", name, err)
	}
	return nil
}

// Load reads an envelope and verifies its signature and integrity.
// Symlinks are rejected so a store file cannot point outside the store.
func (s *Store) Load(name string) (*Envelope, error) {
	path, err := s.path(name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path) // #nosec G304 -- path is built from a validated name inside the store root
	if err != nil {
		return nil, fmt.Errorf("baseline: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline: %s is not a regular file", name)
	}
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- path is built from a validated name inside the store root
	if err != nil {
		return nil, fmt.Errorf("baseline: open %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("baseline: stat opened %s: %w", name, err)
	}
	// The file may have been swapped between Lstat and Open. SameFile binds
	// the regular-file check to the descriptor we actually read from.
	if !os.SameFile(info, opened) {
		return nil, fmt.Errorf("baseline: %s changed while being read", name)
	}
	data, err := readLimitedFrom(f, maxEnvelopeBytes)
	if err != nil {
		return nil, fmt.Errorf("baseline: read %s: %w", name, err)
	}
	env := &Envelope{}
	if err := json.Unmarshal(data, env); err != nil {
		// A broken wire format is an integrity failure, not an I/O error:
		// callers must classify it as MALFORMED and fail closed.
		return nil, fmt.Errorf("%w: parse %s: %v", ErrMalformedBaseline, name, err)
	}
	if err := Verify(env); err != nil {
		return nil, fmt.Errorf("baseline: load %s: %w", name, err)
	}
	return env, nil
}

// List returns the sorted names of stored baselines. A missing store
// directory is an empty list, not an error.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir) // #nosec G304 -- store root is operator-controlled local state
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("baseline: list store: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), baselineExtension) {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), baselineExtension)
		if ValidateName(name) == nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// Latest returns the most recently modified baseline name. Ties are broken by
// name so the choice is deterministic on coarse-grained filesystems.
func (s *Store) Latest() (string, error) {
	names, err := s.List()
	if err != nil {
		return "", err
	}
	latest := ""
	var latestMod time.Time
	for _, name := range names {
		path, err := s.path(name)
		if err != nil {
			return "", err
		}
		info, err := os.Lstat(path) // #nosec G304 -- name came from List()
		if err != nil {
			return "", fmt.Errorf("baseline: stat %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if latest == "" || info.ModTime().After(latestMod) ||
			(info.ModTime().Equal(latestMod) && name > latest) {
			latest, latestMod = name, info.ModTime()
		}
	}
	if latest == "" {
		return "", errors.New("baseline: no saved baselines; run `sift baseline save` first")
	}
	return latest, nil
}

// readLimitedFrom bounds reads from an already-open descriptor, so callers can
// bind validation and reading to the same file despite an intervening rename.
func readLimitedFrom(f *os.File, limit int64) ([]byte, error) {
	// limit+1 must stay representable: MaxInt64 would wrap negative and turn
	// a bounded read into a silent zero-byte read.
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("invalid read limit %d", limit)
	}
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		return nil, fmt.Errorf("file exceeds %d byte limit", limit)
	}
	return buf, nil
}
