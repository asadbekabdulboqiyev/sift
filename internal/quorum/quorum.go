// Package quorum implements M-of-N cryptographic approval for high-impact
// actions: production load/pentest runs and issuer-key revocation.
//
// A request names an action and a resource, a threshold and the officers
// allowed to approve it. Each approval is an Ed25519 signature over the
// request digest made with the officer's own key (which may live in a KMS/HSM
// through attest.Signer), and the service verifies it against the officer's
// registered public key before counting it. Approvals are counted per distinct
// officer, so one person holding several keys still counts once.
//
// Fail-closed rules:
//   - an unknown or unregistered officer is refused;
//   - a duplicate approval is refused;
//   - an expired request cannot be approved or relied upon;
//   - Require returns ErrNoApproval unless a request is approved for exactly
//     the action and resource asked about.
package quorum

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// Actions gated by quorum.
const (
	ActionProductionPentest = "pentest.production"
	ActionIssuerRevoke      = "issuer.revoke"
)

// Request states.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
)

// Sentinel errors.
var (
	ErrNotFound       = errors.New("quorum: request not found")
	ErrNoApproval     = errors.New("quorum: no approved request for this action and resource")
	ErrExpired        = errors.New("quorum: request expired")
	ErrUnknownOfficer = errors.New("quorum: officer is not registered for this request")
	ErrDuplicate      = errors.New("quorum: officer already approved")
	ErrBadSignature   = errors.New("quorum: approval signature is invalid")
	ErrInvalid        = errors.New("quorum: invalid request")
)

// Officer is an authorized approver.
type Officer struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"` // hex Ed25519 public key
	Role      string `json:"role,omitempty"`
}

// OfficersConfig is the JSON shape of the officer registry file:
//
//	{"threshold": 2, "officers": [{"id": "alice", "public_key": "<hex>"}]}
type OfficersConfig struct {
	Threshold int       `json:"threshold"`
	Officers  []Officer `json:"officers"`
}

// LoadOfficers reads and validates an officer registry file.
func LoadOfficers(path string) ([]Officer, int, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator selects the officer file.
	if err != nil {
		return nil, 0, err
	}
	var cfg OfficersConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, 0, fmt.Errorf("quorum: parse officer file %s: %w", path, err)
	}
	if len(cfg.Officers) == 0 {
		return nil, 0, fmt.Errorf("%w: officer file %s lists no officers", ErrInvalid, path)
	}
	return cfg.Officers, cfg.Threshold, nil
}

// Paths resolves the quorum store directory and officer registry from the
// environment (SIFT_QUORUM_DIR, SIFT_QUORUM_OFFICERS), falling back to base,
// the Sift home directory.
func Paths(base string) (storeDir, officersFile string) {
	storeDir = strings.TrimSpace(os.Getenv("SIFT_QUORUM_DIR"))
	if storeDir == "" {
		storeDir = filepath.Join(base, "quorum")
	}
	officersFile = strings.TrimSpace(os.Getenv("SIFT_QUORUM_OFFICERS"))
	if officersFile == "" {
		officersFile = filepath.Join(base, "quorum-officers.json")
	}
	return storeDir, officersFile
}

// Open loads the quorum service from a store directory and an officer
// registry. configured is false when the registry does not exist: quorum is
// then not in force in this deployment (backward-compatible local use).
func Open(storeDir, officersFile string) (svc *Service, configured bool, err error) {
	if _, err := os.Stat(officersFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	officers, threshold, err := LoadOfficers(officersFile)
	if err != nil {
		return nil, false, err
	}
	store, err := OpenFileStore(storeDir)
	if err != nil {
		return nil, false, err
	}
	svc, err = New(store, officers, threshold)
	if err != nil {
		return nil, false, err
	}
	return svc, true, nil
}

// Approval is one officer's signature over the request digest.
type Approval struct {
	Officer   string    `json:"officer"`
	SignedAt  time.Time `json:"signed_at"`
	Signature string    `json:"signature"` // hex
}

// Request is one M-of-N approval.
type Request struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	Action      string     `json:"action"`
	Resource    string     `json:"resource"`
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Threshold   int        `json:"threshold"`
	Officers    []string   `json:"officers"` // officer ids allowed to approve
	Approvals   []Approval `json:"approvals"`
	State       string     `json:"state"`
}

// Digest is the canonical byte string an officer signs. Every field that
// changes the meaning of the approval is covered.
func (r Request) Digest() []byte {
	officers := append([]string(nil), r.Officers...)
	sort.Strings(officers)
	canon := strings.Join([]string{
		"quorum/v1",
		"id=" + r.ID,
		"tenant=" + r.TenantID,
		"action=" + r.Action,
		"resource=" + r.Resource,
		fmt.Sprintf("threshold=%d", r.Threshold),
		"officers=" + strings.Join(officers, ","),
		"expires=" + r.ExpiresAt.UTC().Format(time.RFC3339),
	}, "\n")
	sum := sha256.Sum256([]byte(canon))
	return sum[:]
}

// Store persists requests. Implementations must scope every method by tenant.
type Store interface {
	Create(ctx context.Context, r Request) (Request, error)
	Get(ctx context.Context, tenantID, id string) (Request, error)
	Update(ctx context.Context, r Request) (Request, error)
	List(ctx context.Context, tenantID string, limit int) ([]Request, error)
}

// Hook event kinds delivered to Hooks.OnEvent.
const (
	EventRequested = "requested"
	EventApproved  = "approved"
)

// Event is one quorum state change. Approval is set on EventApproved.
type Event struct {
	Kind     string
	Request  Request
	Approval *Approval
}

// Hooks are optional observers of the quorum state machine (SOC alerting, an
// audit trail). OnEvent runs synchronously on the caller's path, so it must
// be fast and must not block; an alerting dispatcher's non-blocking Enqueue is
// the intended consumer.
type Hooks struct {
	OnEvent func(Event)
}

// SetHooks installs (or, with a zero Hooks, clears) the service hooks.
func (s *Service) SetHooks(h Hooks) { s.hooks = h }

func (s *Service) emit(ev Event) {
	if s.hooks.OnEvent != nil {
		s.hooks.OnEvent(ev)
	}
}

// Service is the approval state machine.
type Service struct {
	store     Store
	officers  map[string]Officer
	threshold int
	ttl       time.Duration
	now       func() time.Time
	hooks     Hooks
}

// New builds a Service. threshold <= 0 defaults to 2; ttl <= 0 defaults to 24h.
func New(store Store, officers []Officer, threshold int) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalid)
	}
	byID := make(map[string]Officer, len(officers))
	for _, o := range officers {
		if o.ID == "" {
			return nil, fmt.Errorf("%w: officer without id", ErrInvalid)
		}
		raw, err := hex.DecodeString(o.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: officer %q has no valid Ed25519 public key", ErrInvalid, o.ID)
		}
		if _, dup := byID[o.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate officer %q", ErrInvalid, o.ID)
		}
		byID[o.ID] = o
	}
	if threshold <= 0 {
		threshold = 2
	}
	if threshold > len(byID) {
		return nil, fmt.Errorf("%w: threshold %d exceeds %d officers", ErrInvalid, threshold, len(byID))
	}
	return &Service{store: store, officers: byID, threshold: threshold, ttl: 24 * time.Hour, now: time.Now}, nil
}

// Registry returns the configured approval threshold and the number of
// registered officers.
func (s *Service) Registry() (threshold, officers int) {
	return s.threshold, len(s.officers)
}

// SetTTL overrides the request lifetime.
func (s *Service) SetTTL(d time.Duration) {
	if d > 0 {
		s.ttl = d
	}
}

// SetNow overrides the clock (tests).
func (s *Service) SetNow(f func() time.Time) {
	if f != nil {
		s.now = f
	}
}

func (s *Service) officer(id string) (Officer, bool) {
	o, ok := s.officers[id]
	return o, ok
}

func validSegment(s string) bool {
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

// Request opens a new approval request. When threshold is 0 the service
// default is used. The officer set defaults to every registered officer.
func (s *Service) Request(ctx context.Context, tenantID, action, resource, requestedBy string, threshold int, officerIDs []string) (Request, error) {
	if !validSegment(tenantID) {
		return Request{}, fmt.Errorf("%w: tenant id %q", ErrInvalid, tenantID)
	}
	if strings.TrimSpace(action) == "" || strings.TrimSpace(resource) == "" {
		return Request{}, fmt.Errorf("%w: action and resource are required", ErrInvalid)
	}
	if threshold <= 0 {
		threshold = s.threshold
	}
	if len(officerIDs) == 0 {
		for id := range s.officers {
			officerIDs = append(officerIDs, id)
		}
		sort.Strings(officerIDs)
	}
	if threshold > len(officerIDs) {
		return Request{}, fmt.Errorf("%w: threshold %d exceeds %d officers", ErrInvalid, threshold, len(officerIDs))
	}
	for _, id := range officerIDs {
		if _, ok := s.officer(id); !ok {
			return Request{}, fmt.Errorf("%w: %q", ErrUnknownOfficer, id)
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return Request{}, err
	}
	now := s.now().UTC()
	req := Request{
		ID:          hex.EncodeToString(raw),
		TenantID:    tenantID,
		Action:      action,
		Resource:    resource,
		RequestedBy: requestedBy,
		RequestedAt: now,
		ExpiresAt:   now.Add(s.ttl),
		Threshold:   threshold,
		Officers:    officerIDs,
		State:       StatePending,
	}
	created, err := s.store.Create(ctx, req)
	if err == nil {
		s.emit(Event{Kind: EventRequested, Request: created})
	}
	return created, err
}

// Approve signs the request digest with the officer's signer and records the
// approval. The signature is checked against the officer's registered public
// key before it counts.
func (s *Service) Approve(ctx context.Context, tenantID, id, officerID string, signer attest.Signer) (Request, error) {
	if signer == nil {
		return Request{}, fmt.Errorf("%w: no signer", ErrBadSignature)
	}
	req, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return Request{}, err
	}
	if err := s.checkApprovable(req, officerID); err != nil {
		return Request{}, err
	}
	o, _ := s.officer(officerID)
	if signer.KeyID() != o.PublicKey {
		// The signing identity must be the registered officer key: a different
		// key (even a valid one) is not this officer.
		return Request{}, fmt.Errorf("%w: signer key does not match officer %q", ErrBadSignature, officerID)
	}
	sig, err := signer.Sign(ctx, req.Digest())
	if err != nil {
		return Request{}, fmt.Errorf("quorum: sign approval: %w", err)
	}
	return s.ApproveSignature(ctx, tenantID, id, officerID, sig)
}

// ApproveSignature records an approval made elsewhere: the officer signed the
// request digest (Request.Digest) with their registered key, possibly in an
// HSM that never exports it. The signature is verified here before it counts.
func (s *Service) ApproveSignature(ctx context.Context, tenantID, id, officerID string, sig []byte) (Request, error) {
	req, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return Request{}, err
	}
	if err := s.checkApprovable(req, officerID); err != nil {
		return Request{}, err
	}
	o, _ := s.officer(officerID)
	pub, err := hex.DecodeString(o.PublicKey)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), req.Digest(), sig) {
		return Request{}, fmt.Errorf("%w: %q", ErrBadSignature, officerID)
	}
	req.Approvals = append(req.Approvals, Approval{
		Officer:   officerID,
		SignedAt:  s.now().UTC(),
		Signature: hex.EncodeToString(sig),
	})
	if distinctApprovals(req) >= req.Threshold {
		req.State = StateApproved
	}
	updated, err := s.store.Update(ctx, req)
	if err == nil && len(req.Approvals) > 0 {
		ap := req.Approvals[len(req.Approvals)-1]
		s.emit(Event{Kind: EventApproved, Request: updated, Approval: &ap})
	}
	return updated, err
}

// checkApprovable enforces the fail-closed rules shared by both approval
// paths: the request must exist, be pending and unexpired, name the officer,
// not already carry their approval, and the officer must be registered.
func (s *Service) checkApprovable(req Request, officerID string) error {
	if s.now().UTC().After(req.ExpiresAt) {
		return ErrExpired
	}
	if req.State != StatePending {
		return fmt.Errorf("%w: request is %s", ErrInvalid, req.State)
	}
	if !contains(req.Officers, officerID) {
		return fmt.Errorf("%w: %q", ErrUnknownOfficer, officerID)
	}
	for _, ap := range req.Approvals {
		if ap.Officer == officerID {
			return fmt.Errorf("%w: %q", ErrDuplicate, officerID)
		}
	}
	if _, ok := s.officer(officerID); !ok {
		return fmt.Errorf("%w: %q", ErrUnknownOfficer, officerID)
	}
	return nil
}

// Status returns the request, marking it expired when its window has passed.
func (s *Service) Status(ctx context.Context, tenantID, id string) (Request, error) {
	req, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return Request{}, err
	}
	if req.State == StatePending && s.now().UTC().After(req.ExpiresAt) {
		req.State = StateRejected
		if u, err := s.store.Update(ctx, req); err == nil {
			req = u
		}
	}
	return req, nil
}

// Require returns the approved request covering (action, resource) or
// ErrNoApproval. It is the enforcement point for callers.
func (s *Service) Require(ctx context.Context, tenantID, action, resource string) (Request, error) {
	list, err := s.store.List(ctx, tenantID, 1000)
	if err != nil {
		return Request{}, err
	}
	for _, req := range list {
		if req.Action != action || req.Resource != resource || req.State != StateApproved {
			continue
		}
		if s.now().UTC().After(req.ExpiresAt) {
			continue
		}
		// Re-verify every signature: a request file is on disk and could have
		// been edited, so State alone is not trusted at the enforcement point.
		valid, err := s.verifyApprovals(req)
		if err != nil || valid < req.Threshold {
			continue
		}
		return req, nil
	}
	return Request{}, fmt.Errorf("%w: %s on %s", ErrNoApproval, action, resource)
}

// verifyApprovals re-checks every recorded approval against the request
// digest and the registered officer keys, and returns the number of distinct
// officers with a valid signature.
func (s *Service) verifyApprovals(r Request) (int, error) {
	digest := r.Digest()
	seen := map[string]struct{}{}
	for _, ap := range r.Approvals {
		o, ok := s.officer(ap.Officer)
		if !ok || !contains(r.Officers, ap.Officer) {
			return 0, fmt.Errorf("%w: %q", ErrUnknownOfficer, ap.Officer)
		}
		pub, err := hex.DecodeString(o.PublicKey)
		if err != nil {
			return 0, ErrBadSignature
		}
		sig, err := hex.DecodeString(ap.Signature)
		if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), digest, sig) {
			return 0, fmt.Errorf("%w: %q", ErrBadSignature, ap.Officer)
		}
		seen[ap.Officer] = struct{}{}
	}
	return len(seen), nil
}

// List returns the tenant's requests.
func (s *Service) List(ctx context.Context, tenantID string, limit int) ([]Request, error) {
	return s.store.List(ctx, tenantID, limit)
}

func contains(set []string, v string) bool {
	for _, x := range set {
		if x == v {
			return true
		}
	}
	return false
}

// distinctApprovals counts approvals from distinct officers. Duplicates are
// refused on write; counting defensively keeps a hand-edited file honest.
func distinctApprovals(r Request) int {
	seen := map[string]struct{}{}
	for _, ap := range r.Approvals {
		seen[ap.Officer] = struct{}{}
	}
	return len(seen)
}

// --- file-backed store ---

// FileStore keeps requests as JSON files: <root>/tenants/<tenant>/requests/<id>.json.
type FileStore struct {
	root string
	mu   sync.Mutex
}

// OpenFileStore creates root if needed.
func OpenFileStore(root string) (*FileStore, error) {
	if root == "" {
		return nil, errors.New("quorum: empty store root")
	}
	if err := os.MkdirAll(filepath.Join(root, "tenants"), 0o700); err != nil {
		return nil, err
	}
	return &FileStore{root: root}, nil
}

func (f *FileStore) dir(tenantID string) (string, error) {
	if !validSegment(tenantID) {
		return "", fmt.Errorf("%w: tenant id %q", ErrInvalid, tenantID)
	}
	return filepath.Join(f.root, "tenants", tenantID, "requests"), nil
}

func (f *FileStore) path(tenantID, id string) (string, error) {
	if !validSegment(id) {
		return "", fmt.Errorf("%w: request id %q", ErrInvalid, id)
	}
	dir, err := f.dir(tenantID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id+".json"), nil
}

// Create stores a new request; an existing id is a conflict.
func (f *FileStore) Create(_ context.Context, r Request) (Request, error) {
	path, err := f.path(r.TenantID, r.ID)
	if err != nil {
		return Request{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := os.Stat(path); err == nil {
		return Request{}, fmt.Errorf("%w: request %q exists", ErrInvalid, r.ID)
	}
	return r, f.write(path, r)
}

// Get reads one request, refusing a file whose embedded tenant differs.
func (f *FileStore) Get(_ context.Context, tenantID, id string) (Request, error) {
	path, err := f.path(tenantID, id)
	if err != nil {
		return Request{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.read(path, tenantID)
}

func (f *FileStore) read(path, tenantID string) (Request, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the store root plus validated tenant/id segments.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Request{}, ErrNotFound
		}
		return Request{}, err
	}
	var r Request
	if err := json.Unmarshal(raw, &r); err != nil {
		return Request{}, err
	}
	if r.TenantID != tenantID {
		return Request{}, ErrNotFound
	}
	return r, nil
}

// Update rewrites an existing request atomically.
func (f *FileStore) Update(_ context.Context, r Request) (Request, error) {
	path, err := f.path(r.TenantID, r.ID)
	if err != nil {
		return Request{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.read(path, r.TenantID); err != nil {
		return Request{}, err
	}
	return r, f.write(path, r)
}

// List returns the tenant's requests, newest first.
func (f *FileStore) List(_ context.Context, tenantID string, limit int) ([]Request, error) {
	dir, err := f.dir(tenantID)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Request
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		r, err := f.read(filepath.Join(dir, e.Name()), tenantID)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RequestedAt.Equal(out[j].RequestedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].RequestedAt.After(out[j].RequestedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// write persists r atomically (temp file, fsync, rename).
func (f *FileStore) write(path string, r Request) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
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
	return os.Rename(name, path)
}
