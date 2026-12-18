package storage

// filestore.go — the file-backed Store. It is the default backend and keeps a
// documented layout under one root:
//
//	<root>/tenants/<tenantID>/jobs/<jobID>.json
//	<root>/tenants/<tenantID>/reports/<reportID>.json
//	<root>/tenants/<tenantID>/authz-audit.log          (authz.Entry JSON lines)
//	<root>/tenants/<tenantID>/translog/<logID>/state.json
//	<root>/tenants/<tenantID>/translog/<logID>/leaves/<index>.json
//	<root>/tenants/<tenantID>/translog/<logID>/heads/<treeSize>.json
//	<root>/tenants/<tenantID>/blobs/<key segments...>
//
// Every tenant lives under its own directory, so cross-tenant reads are
// impossible by construction: no method ever builds a path from an id without
// the validated tenant directory in front of it. Writes are atomic
// (temp file + fsync + rename).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

// FileStore is the file-backed Store implementation.
type FileStore struct {
	root string

	// transMu serializes appends inside this process; flock serializes them
	// across processes.
	transMu sync.Mutex
}

// OpenFileStore creates root (mode 0700) if needed and returns the store.
func OpenFileStore(root string) (*FileStore, error) {
	if root == "" {
		return nil, errors.New("storage: empty root directory")
	}
	if err := os.MkdirAll(filepath.Join(root, "tenants"), 0o700); err != nil {
		return nil, fmt.Errorf("storage: create root: %w", err)
	}
	return &FileStore{root: root}, nil
}

// Root returns the store root.
func (f *FileStore) Root() string { return f.root }

// AuditJobs implements Store.
func (f *FileStore) AuditJobs() AuditJobStore { return &fileJobs{fs: f} }

// Reports implements Store.
func (f *FileStore) Reports() ReportStore { return &fileReports{fs: f} }

// AuthzAudits implements Store.
func (f *FileStore) AuthzAudits() AuthzAuditStore { return &fileAuthzAudit{fs: f} }

// TransLogs implements Store.
func (f *FileStore) TransLogs() TransLogStore { return &fileTransLog{fs: f} }

// Blobs returns the local artifact store rooted at <root>/blobs.
func (f *FileStore) Blobs() ArtifactBlobStore {
	return &LocalBlobStore{root: filepath.Join(f.root, "blobs")}
}

func (f *FileStore) tenantDir(t string) (string, error) {
	t, err := tenantID(t)
	if err != nil {
		return "", err
	}
	return filepath.Join(f.root, "tenants", t), nil
}

// writeFileAtomic writes data to path via a same-directory temp file, fsync
// and rename, so a crash leaves either the old or the new content, never a
// torn file.
func writeFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// readJSONFile decodes path into v, mapping a missing file to ErrNotFound.
func readJSONFile(path string, v any) error {
	// #nosec G304 -- path is the store root plus validated tenant/id segments.
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("storage: decode %s: %w", filepath.Base(path), err)
	}
	return nil
}

// --- jobs ---

type fileJobs struct{ fs *FileStore }

func (j *fileJobs) path(tenant, id string) (string, error) {
	if !ValidSegment(id) {
		return "", fmt.Errorf("%w: job id %q", ErrInvalidKey, id)
	}
	dir, err := j.fs.tenantDir(tenant)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "jobs", id+".json"), nil
}

func (j *fileJobs) Create(_ context.Context, job AuditJob) (AuditJob, error) {
	if err := job.Validate(); err != nil {
		return AuditJob{}, err
	}
	path, err := j.path(job.TenantID, job.ID)
	if err != nil {
		return AuditJob{}, err
	}
	if _, err := os.Stat(path); err == nil {
		return AuditJob{}, ErrConflict
	}
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	job.UpdatedAt = job.CreatedAt
	raw, err := json.Marshal(job)
	if err != nil {
		return AuditJob{}, err
	}
	if err := writeFileAtomic(path, raw, 0o600); err != nil {
		return AuditJob{}, err
	}
	return job, nil
}

func (j *fileJobs) Get(_ context.Context, tenant, id string) (AuditJob, error) {
	path, err := j.path(tenant, id)
	if err != nil {
		return AuditJob{}, err
	}
	var job AuditJob
	if err := readJSONFile(path, &job); err != nil {
		return AuditJob{}, err
	}
	if job.TenantID != tenant {
		// Defense in depth: the path already isolates tenants, but a copied
		// file with a different embedded tenant is not this tenant's job.
		return AuditJob{}, ErrNotFound
	}
	return job, nil
}

func (j *fileJobs) Update(_ context.Context, job AuditJob) (AuditJob, error) {
	if err := job.Validate(); err != nil {
		return AuditJob{}, err
	}
	path, err := j.path(job.TenantID, job.ID)
	if err != nil {
		return AuditJob{}, err
	}
	var existing AuditJob
	if err := readJSONFile(path, &existing); err != nil {
		return AuditJob{}, err
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = existing.CreatedAt
	}
	now := time.Now().UTC()
	if !now.After(existing.UpdatedAt) {
		now = existing.UpdatedAt.Add(time.Nanosecond)
	}
	job.UpdatedAt = now
	raw, err := json.Marshal(job)
	if err != nil {
		return AuditJob{}, err
	}
	if err := writeFileAtomic(path, raw, 0o600); err != nil {
		return AuditJob{}, err
	}
	return job, nil
}

func (j *fileJobs) Delete(_ context.Context, tenant, id string) error {
	path, err := j.path(tenant, id)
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

func (j *fileJobs) List(_ context.Context, tenant string, limit int) ([]AuditJob, error) {
	dir, err := j.fs.tenantDir(tenant)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "jobs"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]AuditJob, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var job AuditJob
		if err := readJSONFile(filepath.Join(dir, "jobs", e.Name()), &job); err != nil {
			return nil, err
		}
		if job.TenantID == tenant {
			out = append(out, job)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].UpdatedAt.Equal(out[b].UpdatedAt) {
			return out[a].ID < out[b].ID
		}
		return out[a].UpdatedAt.After(out[b].UpdatedAt)
	})
	if n := normalizeLimit(limit, 100, 1000); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// --- reports ---

type fileReports struct{ fs *FileStore }

func (r *fileReports) path(tenant, id string) (string, error) {
	if !ValidSegment(id) {
		return "", fmt.Errorf("%w: report id %q", ErrInvalidKey, id)
	}
	dir, err := r.fs.tenantDir(tenant)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "reports", id+".json"), nil
}

func (r *fileReports) Put(_ context.Context, rep Report) (Report, error) {
	if err := rep.Validate(); err != nil {
		return Report{}, err
	}
	path, err := r.path(rep.TenantID, rep.ID)
	if err != nil {
		return Report{}, err
	}
	if _, err := os.Stat(path); err == nil {
		return Report{}, ErrConflict
	}
	if rep.CreatedAt.IsZero() {
		rep.CreatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		return Report{}, err
	}
	if err := writeFileAtomic(path, raw, 0o600); err != nil {
		return Report{}, err
	}
	return rep, nil
}

func (r *fileReports) Get(_ context.Context, tenant, id string) (Report, error) {
	path, err := r.path(tenant, id)
	if err != nil {
		return Report{}, err
	}
	var rep Report
	if err := readJSONFile(path, &rep); err != nil {
		return Report{}, err
	}
	if rep.TenantID != tenant {
		return Report{}, ErrNotFound
	}
	return rep, nil
}

func (r *fileReports) List(_ context.Context, tenant, kind string, limit int) ([]Report, error) {
	dir, err := r.fs.tenantDir(tenant)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "reports"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]Report, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var rep Report
		if err := readJSONFile(filepath.Join(dir, "reports", e.Name()), &rep); err != nil {
			return nil, err
		}
		if rep.TenantID != tenant || (kind != "" && rep.Kind != kind) {
			continue
		}
		// Listing is metadata-only: drop the payload so a long list cannot
		// hold every certificate body in memory.
		rep.Payload = nil
		out = append(out, rep)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].CreatedAt.Equal(out[b].CreatedAt) {
			return out[a].ID < out[b].ID
		}
		return out[a].CreatedAt.After(out[b].CreatedAt)
	})
	if n := normalizeLimit(limit, 100, 1000); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// --- authz audit ---

type fileAuthzAudit struct{ fs *FileStore }

func (a *fileAuthzAudit) path(tenant string) (string, error) {
	dir, err := a.fs.tenantDir(tenant)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "authz-audit.log"), nil
}

func (a *fileAuthzAudit) Append(_ context.Context, tenant string, e authz.Entry) (authz.Entry, error) {
	path, err := a.path(tenant)
	if err != nil {
		return authz.Entry{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return authz.Entry{}, err
	}
	l, err := authz.Open(path)
	if err != nil {
		return authz.Entry{}, err
	}
	defer func() { _ = l.Close() }()
	return l.Append(e)
}

func (a *fileAuthzAudit) List(_ context.Context, tenant string, limit int) ([]authz.Entry, error) {
	path, err := a.path(tenant)
	if err != nil {
		return nil, err
	}
	entries, err := authz.ReadAll(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if n := normalizeLimit(limit, 100, 1000); len(entries) > n {
		entries = entries[len(entries)-n:]
	}
	return entries, nil
}

func (a *fileAuthzAudit) Verify(_ context.Context, tenant string) (int, error) {
	path, err := a.path(tenant)
	if err != nil {
		return 0, err
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	return authz.Verify(path)
}

// --- transparency log ---

type fileTransLog struct{ fs *FileStore }

func (l *fileTransLog) dir(tenant, logID string) (string, error) {
	if !ValidSegment(logID) {
		return "", fmt.Errorf("%w: log id %q", ErrInvalidKey, logID)
	}
	td, err := l.fs.tenantDir(tenant)
	if err != nil {
		return "", err
	}
	return filepath.Join(td, "translog", logID), nil
}

type leafFile struct {
	Index      int64     `json:"index"`
	LeafHash   string    `json:"leaf_hash"`
	Data       []byte    `json:"data"`
	AppendedAt time.Time `json:"appended_at"`
}

// withLock runs fn while holding both the in-process mutex and the cross-
// process flock on <dir>/lock.
func (l *fileTransLog) withLock(dir string, fn func() error) error {
	l.fs.transMu.Lock()
	defer l.fs.transMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// #nosec G304 -- dir is built from validated tenant/log segments under the store root.
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := lockExclusive(lock); err != nil {
		return err
	}
	defer func() { _ = unlockExclusive(lock) }()
	return fn()
}

func (l *fileTransLog) readState(dir string) (merkleState, error) {
	var st merkleState
	err := readJSONFile(filepath.Join(dir, "state.json"), &st)
	if errors.Is(err, ErrNotFound) {
		return merkleState{}, nil
	}
	return st, err
}

func (l *fileTransLog) AppendLeaf(_ context.Context, tenant, logID string, data []byte) (TransLogLeaf, error) {
	if len(data) == 0 {
		return TransLogLeaf{}, errors.New("storage: empty leaf data")
	}
	dir, err := l.dir(tenant, logID)
	if err != nil {
		return TransLogLeaf{}, err
	}
	var out TransLogLeaf
	err = l.withLock(dir, func() error {
		st, err := l.readState(dir)
		if err != nil {
			return err
		}
		leavesDir := filepath.Join(dir, "leaves")
		// Recovery: a crash between the leaf write and the state write leaves
		// exactly one leaf at index size unaccounted for. Fold it in before
		// appending so the tree can never fork.
		pending := filepath.Join(leavesDir, fmt.Sprintf("%020d.json", st.Size))
		if _, err := os.Stat(pending); err == nil {
			var lf leafFile
			if err := readJSONFile(pending, &lf); err != nil {
				return err
			}
			raw, err := decodeLeafHash(lf)
			if err != nil {
				return err
			}
			st.Append(raw)
			if err := writeState(dir, st); err != nil {
				return err
			}
		}
		hash := trustkernel.LeafHash(data)
		lf := leafFile{Index: st.Size, LeafHash: fmt.Sprintf("%x", hash[:]), Data: data, AppendedAt: time.Now().UTC()}
		rawLeaf, err := json.Marshal(lf)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(leavesDir, fmt.Sprintf("%020d.json", st.Size)), rawLeaf, 0o600); err != nil {
			return err
		}
		st.Append(hash)
		if err := writeState(dir, st); err != nil {
			return err
		}
		out = TransLogLeaf{
			TenantID: tenant, LogID: logID, Index: lf.Index,
			LeafHash: hash[:], Data: data, AppendedAt: lf.AppendedAt,
		}
		return nil
	})
	return out, err
}

func decodeLeafHash(lf leafFile) (trustkernel.Hash, error) {
	var h trustkernel.Hash
	raw, err := hex.DecodeString(lf.LeafHash)
	if err != nil || len(raw) != len(h) {
		return h, errors.New("storage: corrupt leaf hash")
	}
	copy(h[:], raw)
	return h, nil
}

func writeState(dir string, st merkleState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "state.json"), raw, 0o600)
}

func (l *fileTransLog) Leaf(_ context.Context, tenant, logID string, index int64) (TransLogLeaf, error) {
	if index < 0 {
		return TransLogLeaf{}, fmt.Errorf("%w: negative index", ErrInvalidKey)
	}
	dir, err := l.dir(tenant, logID)
	if err != nil {
		return TransLogLeaf{}, err
	}
	var lf leafFile
	if err := readJSONFile(filepath.Join(dir, "leaves", fmt.Sprintf("%020d.json", index)), &lf); err != nil {
		return TransLogLeaf{}, err
	}
	hash, err := decodeLeafHash(lf)
	if err != nil {
		return TransLogLeaf{}, err
	}
	if hash != trustkernel.LeafHash(lf.Data) {
		return TransLogLeaf{}, errors.New("storage: leaf data does not match its hash")
	}
	return TransLogLeaf{TenantID: tenant, LogID: logID, Index: lf.Index, LeafHash: hash[:], Data: lf.Data, AppendedAt: lf.AppendedAt}, nil
}

func (l *fileTransLog) Size(_ context.Context, tenant, logID string) (int64, error) {
	dir, err := l.dir(tenant, logID)
	if err != nil {
		return 0, err
	}
	st, err := l.readState(dir)
	if err != nil {
		return 0, err
	}
	return st.Size, nil
}

func (l *fileTransLog) Root(_ context.Context, tenant, logID string) (int64, []byte, error) {
	dir, err := l.dir(tenant, logID)
	if err != nil {
		return 0, nil, err
	}
	st, err := l.readState(dir)
	if err != nil {
		return 0, nil, err
	}
	root := st.Root()
	return st.Size, root[:], nil
}

func (l *fileTransLog) PutSignedHead(_ context.Context, h SignedTreeHead) error {
	if h.TreeSize < 0 || len(h.RootHash) != 32 {
		return fmt.Errorf("%w: malformed tree head", ErrInvalidKey)
	}
	dir, err := l.dir(h.TenantID, h.LogID)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "heads", strconv.FormatInt(h.TreeSize, 10)+".json")
	if _, err := os.Stat(path); err == nil {
		var existing SignedTreeHead
		if err := readJSONFile(path, &existing); err != nil {
			return err
		}
		if string(existing.RootHash) != string(h.RootHash) {
			// Two different roots for one size is a fork: refuse to store it.
			return ErrConflict
		}
		return nil
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func (l *fileTransLog) LatestSignedHead(_ context.Context, tenant, logID string) (SignedTreeHead, error) {
	dir, err := l.dir(tenant, logID)
	if err != nil {
		return SignedTreeHead{}, err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "heads"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return SignedTreeHead{}, ErrNotFound
		}
		return SignedTreeHead{}, err
	}
	best := int64(-1)
	bestName := ""
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		n, err := strconv.ParseInt(basenameNoExt(e.Name()), 10, 64)
		if err != nil {
			continue
		}
		if n > best {
			best, bestName = n, e.Name()
		}
	}
	if bestName == "" {
		return SignedTreeHead{}, ErrNotFound
	}
	var h SignedTreeHead
	if err := readJSONFile(filepath.Join(dir, "heads", bestName), &h); err != nil {
		return SignedTreeHead{}, err
	}
	if h.TenantID != tenant || h.LogID != logID {
		return SignedTreeHead{}, ErrNotFound
	}
	return h, nil
}

func basenameNoExt(name string) string {
	ext := filepath.Ext(name)
	return name[:len(name)-len(ext)]
}
