package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/trustkernel"
)

func newFileStore(t *testing.T) *FileStore {
	t.Helper()
	s, err := OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	return s
}

func TestFileStoreJobs(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	jobs := s.AuditJobs()

	created, err := jobs.Create(ctx, AuditJob{ID: "job-1", TenantID: "t1", TargetURL: "https://a.example", State: "queued"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.CreatedAt.IsZero() || !created.UpdatedAt.Equal(created.CreatedAt) {
		t.Fatalf("timestamps not set: %+v", created)
	}
	if _, err := jobs.Create(ctx, AuditJob{ID: "job-1", TenantID: "t1"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Create = %v, want ErrConflict", err)
	}

	got, err := jobs.Get(ctx, "t1", "job-1")
	if err != nil || got.TargetURL != "https://a.example" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	// Tenant isolation: the same id under another tenant does not exist.
	if _, err := jobs.Get(ctx, "t2", "job-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Get = %v, want ErrNotFound", err)
	}
	if _, err := jobs.Get(ctx, "", "job-1"); !errors.Is(err, ErrTenantRequired) {
		t.Fatalf("empty tenant Get = %v, want ErrTenantRequired", err)
	}
	if _, err := jobs.Get(ctx, "../t1", "job-1"); err == nil {
		t.Fatal("traversal tenant accepted")
	}
	if _, err := jobs.Get(ctx, "t1", "../job-1"); err == nil {
		t.Fatal("traversal job id accepted")
	}

	upd, err := jobs.Update(ctx, AuditJob{ID: "job-1", TenantID: "t1", TargetURL: "https://a.example", State: "done"})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !upd.UpdatedAt.After(created.UpdatedAt) {
		t.Fatalf("UpdatedAt did not advance: %v -> %v", created.UpdatedAt, upd.UpdatedAt)
	}
	if _, err := jobs.Update(ctx, AuditJob{ID: "absent", TenantID: "t1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update of a missing job = %v, want ErrNotFound", err)
	}

	if _, err := jobs.Create(ctx, AuditJob{ID: "job-2", TenantID: "t1", TargetURL: "https://b.example"}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	list, err := jobs.List(ctx, "t1", 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	// Ordered by UpdatedAt descending: job-2 was created after job-1's update.
	if list[0].ID != "job-2" || list[1].ID != "job-1" {
		t.Fatalf("List order = %s, %s", list[0].ID, list[1].ID)
	}
	if list, err := jobs.List(ctx, "t2", 0); err != nil || len(list) != 0 {
		t.Fatalf("cross-tenant List = %+v, %v", list, err)
	}
	if list, err := jobs.List(ctx, "t1", 1); err != nil || len(list) != 1 {
		t.Fatalf("limited List = %+v, %v", list, err)
	}

	if err := jobs.Delete(ctx, "t1", "job-2"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := jobs.Delete(ctx, "t1", "job-2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestFileStoreReports(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	reports := s.Reports()

	r1, err := reports.Put(ctx, Report{ID: "r1", TenantID: "t1", Kind: ReportKindRun, Name: "run", Payload: []byte("p1")})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if r1.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not set")
	}
	if _, err := reports.Put(ctx, Report{ID: "r1", TenantID: "t1", Kind: ReportKindRun}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Put = %v, want ErrConflict", err)
	}
	if _, err := reports.Put(ctx, Report{ID: "r2", TenantID: "t2", Kind: ReportKindCertificate, Payload: []byte("p2")}); err != nil {
		t.Fatalf("Put: %v", err)
	}

	got, err := reports.Get(ctx, "t1", "r1")
	if err != nil || string(got.Payload) != "p1" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := reports.Get(ctx, "t2", "r1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Get = %v", err)
	}
	list, err := reports.List(ctx, "t1", ReportKindRun, 0)
	if err != nil || len(list) != 1 || list[0].ID != "r1" {
		t.Fatalf("List kind = %+v, %v", list, err)
	}
	if list[0].Payload != nil {
		t.Fatal("List returned payloads")
	}
	if list, _ := reports.List(ctx, "t1", ReportKindCertificate, 0); len(list) != 0 {
		t.Fatalf("kind filter leaked: %+v", list)
	}
	if list, _ := reports.List(ctx, "t2", "", 0); len(list) != 1 {
		t.Fatalf("cross-tenant List = %+v", list)
	}
}

func TestFileStoreAuthzAuditChain(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	a := s.AuthzAudits()

	for i := 0; i < 3; i++ {
		e, err := a.Append(ctx, "t1", authz.Entry{Action: "loadtest", Targets: []string{"https://a.example"}, Allowed: i != 1})
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		if e.Seq != int64(i+1) || e.Hash == "" {
			t.Fatalf("entry %d = %+v", i, e)
		}
	}
	if _, err := a.Append(ctx, "t2", authz.Entry{Action: "scan"}); err != nil {
		t.Fatalf("Append t2: %v", err)
	}
	entries, err := a.List(ctx, "t1", 0)
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = %d entries, %v", len(entries), err)
	}
	if entries[1].PrevHash != entries[0].Hash {
		t.Fatal("chain not linked")
	}
	n, err := a.Verify(ctx, "t1")
	if err != nil || n != 3 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if n, err := a.Verify(ctx, "t2"); err != nil || n != 1 {
		t.Fatalf("Verify t2 = %d, %v", n, err)
	}
	if n, err := a.Verify(ctx, "t3"); err != nil || n != 0 {
		t.Fatalf("Verify empty tenant = %d, %v", n, err)
	}

	// Tamper with one line: Verify must fail, not silently return a count.
	path := filepath.Join(s.Root(), "tenants", "t1", "authz-audit.log")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	tampered := bytes.Replace(raw, []byte(`"action":"loadtest"`), []byte(`"action":"loadtesT"`), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("tamper did not change the file")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	if _, err := a.Verify(ctx, "t1"); err == nil {
		t.Fatal("Verify accepted a tampered chain")
	}
}

func TestFileStoreTransLog(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	tr := s.TransLogs()

	var hashes []trustkernel.Hash
	for i := 0; i < 5; i++ {
		data := []byte{byte('a' + i)}
		leaf, err := tr.AppendLeaf(ctx, "t1", "log-1", data)
		if err != nil {
			t.Fatalf("AppendLeaf: %v", err)
		}
		if leaf.Index != int64(i) {
			t.Fatalf("index = %d, want %d", leaf.Index, i)
		}
		hashes = append(hashes, trustkernel.LeafHash(data))
	}
	if size, err := tr.Size(ctx, "t1", "log-1"); err != nil || size != 5 {
		t.Fatalf("Size = %d, %v", size, err)
	}
	size, root, err := tr.Root(ctx, "t1", "log-1")
	if err != nil || size != 5 {
		t.Fatalf("Root = %d, %v", size, err)
	}
	want := trustkernel.MerkleRoot(hashes)
	if !bytes.Equal(root, want[:]) {
		t.Fatalf("root mismatch\n got %x\nwant %x", root, want)
	}

	leaf, err := tr.Leaf(ctx, "t1", "log-1", 2)
	if err != nil || !bytes.Equal(leaf.Data, []byte("c")) {
		t.Fatalf("Leaf = %+v, %v", leaf, err)
	}
	if _, err := tr.Leaf(ctx, "t1", "log-1", 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Leaf = %v", err)
	}
	// Tenant isolation: the same log id under t2 has nothing.
	if _, err := tr.Leaf(ctx, "t2", "log-1", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant Leaf = %v", err)
	}
	if size, _ := tr.Size(ctx, "t2", "log-1"); size != 0 {
		t.Fatalf("cross-tenant Size = %d", size)
	}

	head := SignedTreeHead{TenantID: "t1", LogID: "log-1", TreeSize: 5, RootHash: root, Timestamp: time.Now().UTC(), Signature: []byte("sig"), SignerKey: []byte("key")}
	if err := tr.PutSignedHead(ctx, head); err != nil {
		t.Fatalf("PutSignedHead: %v", err)
	}
	got, err := tr.LatestSignedHead(ctx, "t1", "log-1")
	if err != nil || got.TreeSize != 5 || !bytes.Equal(got.RootHash, root) {
		t.Fatalf("LatestSignedHead = %+v, %v", got, err)
	}
	// Same size, different root is a fork and must be refused.
	fork := head
	fork.RootHash = make([]byte, 32)
	if err := tr.PutSignedHead(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatalf("fork PutSignedHead = %v, want ErrConflict", err)
	}
	// Idempotent re-put of the identical head.
	if err := tr.PutSignedHead(ctx, head); err != nil {
		t.Fatalf("idempotent PutSignedHead: %v", err)
	}
	if _, err := tr.LatestSignedHead(ctx, "t2", "log-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant LatestSignedHead = %v", err)
	}
}

// TestFileStoreTransLogRecovery simulates a crash between the leaf write and
// the state write: the next append must fold the orphan leaf in, not fork.
func TestFileStoreTransLogRecovery(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	tr := s.TransLogs()
	if _, err := tr.AppendLeaf(ctx, "t1", "log-1", []byte("a")); err != nil {
		t.Fatalf("AppendLeaf: %v", err)
	}
	dir := filepath.Join(s.Root(), "tenants", "t1", "translog", "log-1")
	statePath := filepath.Join(dir, "state.json")
	var st merkleState
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	// Write the next leaf file without updating the state (the crash window).
	data := []byte("b")
	h := trustkernel.LeafHash(data)
	lf := leafFile{Index: st.Size, LeafHash: hex.EncodeToString(h[:]), Data: data}
	rawLeaf, _ := json.Marshal(lf)
	if err := os.WriteFile(filepath.Join(dir, "leaves", "00000000000000000001.json"), rawLeaf, 0o600); err != nil {
		t.Fatalf("write orphan leaf: %v", err)
	}

	leaf, err := tr.AppendLeaf(ctx, "t1", "log-1", []byte("c"))
	if err != nil {
		t.Fatalf("AppendLeaf after crash: %v", err)
	}
	if leaf.Index != 2 {
		t.Fatalf("index after recovery = %d, want 2", leaf.Index)
	}
	size, root, err := tr.Root(ctx, "t1", "log-1")
	if err != nil || size != 3 {
		t.Fatalf("Root = %d, %v", size, err)
	}
	want := trustkernel.MerkleRoot([]trustkernel.Hash{trustkernel.LeafHash([]byte("a")), trustkernel.LeafHash([]byte("b")), trustkernel.LeafHash([]byte("c"))})
	if !bytes.Equal(root, want[:]) {
		t.Fatal("recovered tree does not match the full leaf list")
	}
}

func TestFileStoreBlobs(t *testing.T) {
	ctx := context.Background()
	s := newFileStore(t)
	blobs := s.Blobs()

	payload := []byte("pcap-bytes")
	info, err := blobs.Put(ctx, "t1/capture.pcap", bytes.NewReader(payload), "application/vnd.tcpdump.pcap")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	sum := sha256.Sum256(payload)
	if info.Size != int64(len(payload)) || info.ETag != hex.EncodeToString(sum[:]) {
		t.Fatalf("info = %+v", info)
	}
	rc, got, err := blobs.Get(ctx, "t1/capture.pcap")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	raw, _ := io.ReadAll(rc)
	// Close before Delete: Windows refuses to unlink an open file, while
	// Unix would let the deferred close hide the missing contract.
	if err := rc.Close(); err != nil {
		t.Fatalf("close blob reader: %v", err)
	}
	if !bytes.Equal(raw, payload) || got.Size != int64(len(payload)) {
		t.Fatalf("Get returned %q (%+v)", raw, got)
	}
	if _, err := blobs.Stat(ctx, "t1/capture.pcap"); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if err := blobs.Delete(ctx, "t1/capture.pcap"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := blobs.Stat(ctx, "t1/capture.pcap"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat after delete = %v", err)
	}
	if err := blobs.Delete(ctx, "t1/capture.pcap"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v", err)
	}
	for _, bad := range []string{"", "/abs", "a//b", "../x", "a/../b", "a/"} {
		if _, err := blobs.Put(ctx, bad, bytes.NewReader(nil), ""); err == nil {
			t.Errorf("invalid key %q accepted", bad)
		}
	}
}
