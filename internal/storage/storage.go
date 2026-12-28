// Package storage is the enterprise persistence layer for Sift artifacts.
//
// It composes four stores that used to be separate ad-hoc disk layouts:
//
//	AuditJobStore    360° audit jobs and their state
//	ReportStore      run reports, baselines and certificates
//	AuthzAuditStore  append-only, hash-chained authorization/admin trail
//	TransLogStore    RFC 6962 Merkle leaves, roots and signed tree heads
//
// plus ArtifactBlobStore for large binary artifacts (PCAP/HAR files, PDF
// certificates, VPMP evidence bundles).
//
// Two implementations exist: FileStore keeps the historical on-disk layout
// (the default and always-available backend) and PostgresStore is the
// HA/enterprise target. Every method takes a TenantID and both implementations
// enforce it: a lookup is always scoped by tenant, so Tenant A can never read
// or write Tenant B's rows, files or Merkle logs.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

// Sentinel errors shared by every backend.
var (
	// ErrNotFound is returned when a record does not exist for this tenant.
	ErrNotFound = errors.New("storage: not found")
	// ErrTenantRequired is returned when a tenant id is empty. An unscoped
	// query is a bug, never a wildcard.
	ErrTenantRequired = errors.New("storage: tenant id is required")
	// ErrInvalidKey is returned for an empty or traversal-capable identifier.
	ErrInvalidKey = errors.New("storage: invalid key")
	// ErrConflict is returned when a record with the same identity exists.
	ErrConflict = errors.New("storage: conflict")
)

// ValidSegment reports whether s is safe as one path/identifier segment:
// non-empty, at most 128 characters, and only [A-Za-z0-9._-], with "." and
// ".." rejected outright. It is the traversal guard every backend shares.
func ValidSegment(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func tenantID(t string) (string, error) {
	if strings.TrimSpace(t) == "" {
		return "", ErrTenantRequired
	}
	if !ValidSegment(t) {
		return "", fmt.Errorf("%w: tenant id %q", ErrInvalidKey, t)
	}
	return t, nil
}

// AuditJob is one 360° audit job and its state.
type AuditJob struct {
	ID        string          `json:"id"`
	TenantID  string          `json:"tenant_id"`
	TargetURL string          `json:"target_url"`
	Mode      string          `json:"mode"`
	State     string          `json:"state"`
	Stages    json.RawMessage `json:"stages,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// Validate checks the identity fields.
func (j AuditJob) Validate() error {
	if !ValidSegment(j.ID) {
		return fmt.Errorf("%w: job id %q", ErrInvalidKey, j.ID)
	}
	_, err := tenantID(j.TenantID)
	return err
}

// AuditJobStore stores 360° audit jobs. Get/Update/Delete always require the
// tenant, so an id alone can never reach another tenant's job.
type AuditJobStore interface {
	Create(ctx context.Context, j AuditJob) (AuditJob, error)
	Get(ctx context.Context, tenantID, id string) (AuditJob, error)
	Update(ctx context.Context, j AuditJob) (AuditJob, error)
	Delete(ctx context.Context, tenantID, id string) error
	List(ctx context.Context, tenantID string, limit int) ([]AuditJob, error)
}

// Report kinds kept by ReportStore.
const (
	ReportKindRun         = "run"
	ReportKindBaseline    = "baseline"
	ReportKindCertificate = "certificate"
)

// Report is an immutable report artifact (run report, baseline snapshot or
// issued certificate JSON).
type Report struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Payload   []byte    `json:"payload"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks the identity fields.
func (r Report) Validate() error {
	if !ValidSegment(r.ID) || !ValidSegment(r.Kind) {
		return fmt.Errorf("%w: report id %q kind %q", ErrInvalidKey, r.ID, r.Kind)
	}
	_, err := tenantID(r.TenantID)
	return err
}

// ReportStore stores immutable reports. Put of an existing (tenant, id) is a
// conflict: a sealed report is evidence, not a cache entry.
type ReportStore interface {
	Put(ctx context.Context, r Report) (Report, error)
	Get(ctx context.Context, tenantID, id string) (Report, error)
	List(ctx context.Context, tenantID, kind string, limit int) ([]Report, error)
}

// AuthzAuditStore is the append-only authorization and admin audit trail.
// Entries keep the exact authz.Entry shape (seq, prev_hash, hash) so a file
// written by the CLI and a row written by the server verify the same way.
type AuthzAuditStore interface {
	Append(ctx context.Context, tenantID string, e authz.Entry) (authz.Entry, error)
	List(ctx context.Context, tenantID string, limit int) ([]authz.Entry, error)
	// Verify recomputes the chain and returns the number of valid entries.
	// A broken chain is an error, never a short count.
	Verify(ctx context.Context, tenantID string) (int, error)
}

// TransLogLeaf is one appended Merkle leaf.
type TransLogLeaf struct {
	TenantID   string    `json:"tenant_id"`
	LogID      string    `json:"log_id"`
	Index      int64     `json:"index"`
	LeafHash   []byte    `json:"leaf_hash"`
	Data       []byte    `json:"data"`
	AppendedAt time.Time `json:"appended_at"`
}

// SignedTreeHead is a signed commitment to a log size and root.
type SignedTreeHead struct {
	TenantID  string    `json:"tenant_id"`
	LogID     string    `json:"log_id"`
	TreeSize  int64     `json:"tree_size"`
	RootHash  []byte    `json:"root_hash"`
	Timestamp time.Time `json:"timestamp"`
	Signature []byte    `json:"signature"`
	SignerKey []byte    `json:"signer_key"`
}

// TransLogStore stores an append-only Merkle log per (tenant, log id). Appends
// are serialized by the backend, so concurrent writers cannot fork the tree.
type TransLogStore interface {
	AppendLeaf(ctx context.Context, tenantID, logID string, data []byte) (TransLogLeaf, error)
	Leaf(ctx context.Context, tenantID, logID string, index int64) (TransLogLeaf, error)
	Size(ctx context.Context, tenantID, logID string) (int64, error)
	// Root returns the current size and RFC 6962 root hash.
	Root(ctx context.Context, tenantID, logID string) (int64, []byte, error)
	PutSignedHead(ctx context.Context, h SignedTreeHead) error
	LatestSignedHead(ctx context.Context, tenantID, logID string) (SignedTreeHead, error)
}

// Store composes the record stores.
type Store interface {
	AuditJobs() AuditJobStore
	Reports() ReportStore
	AuthzAudits() AuthzAuditStore
	TransLogs() TransLogStore
}

// normalizeLimit clamps a list limit: 0 means the backend default, negative is
// rejected by clamping to 1, and a hard maximum keeps one query bounded.
func normalizeLimit(limit, def, max int) int {
	if limit == 0 {
		return def
	}
	if limit < 0 {
		return 1
	}
	if limit > max {
		return max
	}
	return limit
}
