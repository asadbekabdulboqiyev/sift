package storage

// blob.go — ArtifactBlobStore for large opaque artifacts (PCAP/HAR captures,
// PDF certificates, VPMP evidence bundles).
//
// Keys are opaque, slash-separated paths chosen by the caller; a deployment
// that needs tenant isolation uses the tenant id as the first segment
// (<tenantID>/<artifact>). Keys are validated segment by segment, so a key can
// never escape the backend's root or bucket.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BlobInfo describes a stored artifact.
type BlobInfo struct {
	Key         string    `json:"key"`
	Size        int64     `json:"size"`
	ContentType string    `json:"content_type,omitempty"`
	ETag        string    `json:"etag,omitempty"`
	ModTime     time.Time `json:"mod_time"`
}

// ArtifactBlobStore stores and serves large artifacts. Implementations are
// safe for concurrent use.
type ArtifactBlobStore interface {
	// Put stores r under key and returns its metadata. It fails closed: a
	// partial upload never becomes visible under key.
	Put(ctx context.Context, key string, r io.Reader, contentType string) (BlobInfo, error)
	// Get returns the artifact and its metadata (ErrNotFound when absent).
	Get(ctx context.Context, key string) (io.ReadCloser, BlobInfo, error)
	// Stat returns metadata without reading the artifact.
	Stat(ctx context.Context, key string) (BlobInfo, error)
	// Delete removes the artifact (ErrNotFound when absent).
	Delete(ctx context.Context, key string) error
}

// ValidBlobKey reports whether key is a safe slash-separated artifact key.
func ValidBlobKey(key string) bool {
	if key == "" || len(key) > 1024 || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if !ValidSegment(seg) {
			return false
		}
	}
	return true
}

// LocalBlobStore keeps artifacts under one local directory.
type LocalBlobStore struct {
	root string
}

// NewLocalBlobStore returns a store rooted at root.
func NewLocalBlobStore(root string) (*LocalBlobStore, error) {
	if root == "" {
		return nil, errors.New("storage: empty blob root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("storage: create blob root: %w", err)
	}
	return &LocalBlobStore{root: root}, nil
}

func (l *LocalBlobStore) path(key string) (string, error) {
	if !ValidBlobKey(key) {
		return "", fmt.Errorf("%w: blob key %q", ErrInvalidKey, key)
	}
	return filepath.Join(l.root, filepath.FromSlash(key)), nil
}

// Put streams r to disk via a temp file and an atomic rename.
func (l *LocalBlobStore) Put(_ context.Context, key string, r io.Reader, contentType string) (BlobInfo, error) {
	if r == nil {
		return BlobInfo{}, errors.New("storage: nil blob reader")
	}
	path, err := l.path(key)
	if err != nil {
		return BlobInfo{}, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BlobInfo{}, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return BlobInfo{}, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		_ = tmp.Close()
		return BlobInfo{}, fmt.Errorf("storage: write blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return BlobInfo{}, err
	}
	if err := tmp.Close(); err != nil {
		return BlobInfo{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return BlobInfo{}, err
	}
	return BlobInfo{
		Key: key, Size: n, ContentType: contentType,
		ETag: hex.EncodeToString(h.Sum(nil)), ModTime: time.Now().UTC(),
	}, nil
}

// Get opens an artifact for reading.
func (l *LocalBlobStore) Get(_ context.Context, key string) (io.ReadCloser, BlobInfo, error) {
	path, err := l.path(key)
	if err != nil {
		return nil, BlobInfo{}, err
	}
	// #nosec G304 -- path is the store root plus a validated key (no traversal).
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, BlobInfo{}, ErrNotFound
		}
		return nil, BlobInfo{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, BlobInfo{}, err
	}
	return f, BlobInfo{Key: key, Size: st.Size(), ModTime: st.ModTime().UTC()}, nil
}

// Stat returns artifact metadata.
func (l *LocalBlobStore) Stat(_ context.Context, key string) (BlobInfo, error) {
	path, err := l.path(key)
	if err != nil {
		return BlobInfo{}, err
	}
	st, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return BlobInfo{}, ErrNotFound
		}
		return BlobInfo{}, err
	}
	if st.IsDir() {
		return BlobInfo{}, ErrNotFound
	}
	return BlobInfo{Key: key, Size: st.Size(), ModTime: st.ModTime().UTC()}, nil
}

// Delete removes an artifact.
func (l *LocalBlobStore) Delete(_ context.Context, key string) error {
	path, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	return nil
}
