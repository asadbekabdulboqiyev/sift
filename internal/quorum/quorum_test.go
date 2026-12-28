package quorum

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
)

// officer is one test approver: a registered public key plus the signer that
// holds its private half.
type officer struct {
	id     string
	kp     *attest.Keypair
	signer attest.Signer
}

func newOfficer(t *testing.T, id string) officer {
	t.Helper()
	kp, err := attest.GenerateKeypair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return officer{id: id, kp: kp, signer: attest.KeypairSigner{KP: kp}}
}

func (o officer) entry() Officer {
	return Officer{ID: o.id, PublicKey: hex.EncodeToString(o.kp.Public)}
}

func newService(t *testing.T, threshold int, officers ...officer) (*Service, *FileStore) {
	t.Helper()
	store, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	entries := make([]Officer, len(officers))
	for i, o := range officers {
		entries[i] = o.entry()
	}
	svc, err := New(store, entries, threshold)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc, store
}

func mustRequest(t *testing.T, svc *Service, tenantID, action, resource string) Request {
	t.Helper()
	req, err := svc.Request(context.Background(), tenantID, action, resource, "alice", 0, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return req
}

func mustApprove(t *testing.T, svc *Service, tenantID, id string, o officer) Request {
	t.Helper()
	req, err := svc.Approve(context.Background(), tenantID, id, o.id, o.signer)
	if err != nil {
		t.Fatalf("approve %s: %v", o.id, err)
	}
	return req
}

func TestTwoOfThreeApprovalEnablesRequire(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)

	req := mustRequest(t, svc, "acme", ActionProductionPentest, "api.acme.example")
	if req.Threshold != 2 || len(req.Officers) != 3 {
		t.Fatalf("request defaults: threshold=%d officers=%v", req.Threshold, req.Officers)
	}
	if req.State != StatePending {
		t.Fatalf("new request state = %q", req.State)
	}

	// One approval is not enough.
	mustApprove(t, svc, "acme", req.ID, a)
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "api.acme.example"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require with 1-of-2 = %v, want ErrNoApproval", err)
	}

	// The second distinct officer completes the quorum.
	got := mustApprove(t, svc, "acme", req.ID, b)
	if got.State != StateApproved {
		t.Fatalf("state after 2 approvals = %q", got.State)
	}
	if len(got.Approvals) != 2 {
		t.Fatalf("approvals = %d", len(got.Approvals))
	}

	approved, err := svc.Require(ctx, "acme", ActionProductionPentest, "api.acme.example")
	if err != nil {
		t.Fatalf("Require after quorum: %v", err)
	}
	if approved.ID != req.ID {
		t.Fatalf("Require returned %q, want %q", approved.ID, req.ID)
	}

	// A different resource or action is not covered by this approval.
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "other.example"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require other resource = %v, want ErrNoApproval", err)
	}
	if _, err := svc.Require(ctx, "acme", ActionIssuerRevoke, "api.acme.example"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require other action = %v, want ErrNoApproval", err)
	}
}

func TestDuplicateApprovalRefused(t *testing.T) {
	a, b, _ := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, newOfficer(t, "c"))
	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
	mustApprove(t, svc, "acme", req.ID, a)
	if _, err := svc.Approve(context.Background(), "acme", req.ID, a.id, a.signer); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate approve = %v, want ErrDuplicate", err)
	}
}

func TestUnknownOfficerRefused(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)
	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")

	// "a" is registered but not authorized on this request.
	req2, err := svc.Request(ctx, "acme", ActionProductionPentest, "r2", "alice", 2, []string{"b", "c"})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := svc.Approve(ctx, "acme", req2.ID, a.id, a.signer); !errors.Is(err, ErrUnknownOfficer) {
		t.Fatalf("approve unauthorized officer = %v, want ErrUnknownOfficer", err)
	}

	// A completely unregistered id is refused too.
	stranger := newOfficer(t, "stranger")
	if _, err := svc.Approve(ctx, "acme", req.ID, stranger.id, stranger.signer); !errors.Is(err, ErrUnknownOfficer) {
		t.Fatalf("approve unregistered officer = %v, want ErrUnknownOfficer", err)
	}

	// Requesting with an unknown officer fails at creation.
	if _, err := svc.Request(ctx, "acme", ActionProductionPentest, "r3", "alice", 1, []string{"nobody"}); !errors.Is(err, ErrUnknownOfficer) {
		t.Fatalf("request with unknown officer = %v, want ErrUnknownOfficer", err)
	}
}

func TestWrongSignerKeyRefused(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)
	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")

	// b signs while claiming to be a: the key does not match the officer.
	if _, err := svc.Approve(ctx, "acme", req.ID, a.id, b.signer); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("approve with wrong key = %v, want ErrBadSignature", err)
	}
	// nil signer is refused.
	if _, err := svc.Approve(ctx, "acme", req.ID, a.id, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("approve with nil signer = %v, want ErrBadSignature", err)
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc.SetNow(func() time.Time { return now })
	svc.SetTTL(time.Hour)
	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
	mustApprove(t, svc, "acme", req.ID, a)

	// After the window: approval and enforcement both fail.
	svc.SetNow(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := svc.Approve(ctx, "acme", req.ID, b.id, b.signer); !errors.Is(err, ErrExpired) {
		t.Fatalf("approve after expiry = %v, want ErrExpired", err)
	}
	status, err := svc.Status(ctx, "acme", req.ID)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.State != StateRejected {
		t.Fatalf("expired request state = %q, want rejected", status.State)
	}
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "r"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require after expiry = %v, want ErrNoApproval", err)
	}
}

func TestRequireRejectsExpiredApprovedRequest(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc.SetNow(func() time.Time { return now })
	svc.SetTTL(time.Hour)
	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
	mustApprove(t, svc, "acme", req.ID, a)
	mustApprove(t, svc, "acme", req.ID, b)

	// Even an approved request stops counting once expired.
	svc.SetNow(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "r"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require after expiry = %v, want ErrNoApproval", err)
	}
}

func TestTenantIsolation(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)

	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
	mustApprove(t, svc, "acme", req.ID, a)
	mustApprove(t, svc, "acme", req.ID, b)

	// Another tenant cannot read, approve or rely on it.
	if _, err := svc.Status(ctx, "globex", req.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant status = %v, want ErrNotFound", err)
	}
	if _, err := svc.Approve(ctx, "globex", req.ID, a.id, a.signer); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant approve = %v, want ErrNotFound", err)
	}
	if _, err := svc.Require(ctx, "globex", ActionProductionPentest, "r"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("cross-tenant Require = %v, want ErrNoApproval", err)
	}
	list, err := svc.List(ctx, "globex", 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("globex sees %d acme requests", len(list))
	}

	// Invalid tenant ids are refused before touching the filesystem.
	if _, err := svc.Status(ctx, "../acme", req.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("traversal tenant = %v, want ErrInvalid", err)
	}
}

// TestTamperedRequestFileRefused edits the stored JSON the way an attacker
// with disk access would, and checks Require re-verifies instead of trusting
// the recorded state.
func TestTamperedRequestFileRefused(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, store := newService(t, 2, a, b, c)

	req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
	mustApprove(t, svc, "acme", req.ID, a)
	mustApprove(t, svc, "acme", req.ID, b)

	path := filepath.Join(store.root, "tenants", "acme", "requests", req.ID+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read request file: %v", err)
	}
	var stored Request
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// Tamper 1: flip a byte of the first approval signature.
	sig, _ := hex.DecodeString(stored.Approvals[0].Signature)
	sig[0] ^= 0xff
	stored.Approvals[0].Signature = hex.EncodeToString(sig)
	edited, _ := json.MarshalIndent(stored, "", "  ")
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "r"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require with tampered signature = %v, want ErrNoApproval", err)
	}

	// Tamper 2: widen the covered resource; the signed digest no longer matches.
	stored.Approvals[0].Signature = hex.EncodeToString(ed25519.Sign(a.kp.Private, stored.Digest()))
	stored.Resource = "prod.everything"
	edited, _ = json.MarshalIndent(stored, "", "  ")
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}
	if _, err := svc.Require(ctx, "acme", ActionProductionPentest, "prod.everything"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("Require with edited resource = %v, want ErrNoApproval", err)
	}
}

func TestRequestValidation(t *testing.T) {
	ctx := context.Background()
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")

	// Threshold above the officer count is refused at construction.
	if _, err := newServiceErr(t, 4, a, b, c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("threshold > officers = %v, want ErrInvalid", err)
	}
	// Duplicate officer entries are refused.
	store, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(store, []Officer{a.entry(), a.entry()}, 2); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate officers = %v, want ErrInvalid", err)
	}
	// An officer with no valid public key is refused.
	if _, err := New(store, []Officer{{ID: "x", PublicKey: "not-hex"}}, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad public key = %v, want ErrInvalid", err)
	}

	svc, _ := newService(t, 2, a, b, c)
	if _, err := svc.Request(ctx, "acme", "", "r", "alice", 0, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty action = %v, want ErrInvalid", err)
	}
	if _, err := svc.Request(ctx, "acme", ActionProductionPentest, "r", "alice", 5, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("threshold > officer list = %v, want ErrInvalid", err)
	}
}

func newServiceErr(t *testing.T, threshold int, officers ...officer) (*Service, error) {
	t.Helper()
	store, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]Officer, len(officers))
	for i, o := range officers {
		entries[i] = o.entry()
	}
	return New(store, entries, threshold)
}

func TestDigestCanonical(t *testing.T) {
	r := Request{
		ID: "id1", TenantID: "t", Action: "a", Resource: "r",
		Threshold: 2, Officers: []string{"c", "a", "b"},
		ExpiresAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	same := r
	same.Officers = []string{"a", "b", "c"}
	if string(r.Digest()) != string(same.Digest()) {
		t.Fatal("officer order must not change the digest")
	}
	different := r
	different.Resource = "other"
	if string(r.Digest()) == string(different.Digest()) {
		t.Fatal("resource must change the digest")
	}
	different = r
	different.Threshold = 3
	if string(r.Digest()) == string(different.Digest()) {
		t.Fatal("threshold must change the digest")
	}
}

func TestFileStoreRoundTripAndTenantMismatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := OpenFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		ID: "abc", TenantID: "acme", Action: "a", Resource: "r",
		RequestedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC(),
		Threshold: 1, State: StatePending,
	}
	if _, err := store.Create(ctx, req); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := store.Create(ctx, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate create = %v, want ErrInvalid", err)
	}
	got, err := store.Get(ctx, "acme", "abc")
	if err != nil || got.ID != "abc" {
		t.Fatalf("get: %v %v", got, err)
	}
	// A file copied into another tenant's directory is not served.
	otherDir := filepath.Join(root, "tenants", "globex", "requests")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "tenants", "acme", "requests", "abc.json"))
	if err := os.WriteFile(filepath.Join(otherDir, "abc.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "globex", "abc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("copied request = %v, want ErrNotFound", err)
	}
}

// TestRandomness ensures request ids are unique across many creations.
func TestRequestIDsUnique(t *testing.T) {
	a, b, c := newOfficer(t, "a"), newOfficer(t, "b"), newOfficer(t, "c")
	svc, _ := newService(t, 2, a, b, c)
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		req := mustRequest(t, svc, "acme", ActionProductionPentest, "r")
		if seen[req.ID] {
			t.Fatalf("duplicate request id %q", req.ID)
		}
		seen[req.ID] = true
	}
}
