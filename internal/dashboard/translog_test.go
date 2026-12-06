package dashboard

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/asadbekabdulboqiyev/sift/internal/rbac"
	"github.com/asadbekabdulboqiyev/sift/internal/translog"
)

func hexHash(t *testing.T, s string) translog.Hash {
	t.Helper()
	var h translog.Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != translog.HashSize {
		t.Fatalf("bad hex hash %q", s)
	}
	copy(h[:], b)
	return h
}

func hexHashes(t *testing.T, in []string) []translog.Hash {
	t.Helper()
	out := make([]translog.Hash, 0, len(in))
	for _, s := range in {
		out = append(out, hexHash(t, s))
	}
	return out
}

func newTranslogTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := NewServer()
	s.SetTranslogDir(t.TempDir())
	mux := http.NewServeMux()
	mux.HandleFunc("/api/translog/sth", s.handleTranslogSTH)
	mux.HandleFunc("/api/translog/entries", s.handleTranslogEntries)
	mux.HandleFunc("/api/translog/inclusion", s.handleTranslogInclusion)
	mux.HandleFunc("/api/translog/consistency", s.handleTranslogConsistency)
	mux.HandleFunc("/api/translog/append", s.handleTranslogAppend)
	return s, mux
}

func doReq(mux http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, r)
	return rr
}

func TestTranslogAPIEndToEnd(t *testing.T) {
	_, mux := newTranslogTestServer(t)

	for _, d := range []string{"evidence-1", "evidence-2", "evidence-3"} {
		rr := doReq(mux, http.MethodPost, "/api/translog/append", d)
		if rr.Code != http.StatusCreated {
			t.Fatalf("append %q: code=%d body=%s", d, rr.Code, rr.Body.String())
		}
	}

	// Tree head must carry a valid signature.
	rr := doReq(mux, http.MethodGet, "/api/translog/sth", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("sth: code=%d", rr.Code)
	}
	var head translog.TreeHead
	if err := json.Unmarshal(rr.Body.Bytes(), &head); err != nil {
		t.Fatalf("decode sth: %v", err)
	}
	if head.TreeSize != 3 {
		t.Fatalf("tree size = %d, want 3", head.TreeSize)
	}
	if err := translog.VerifyTreeHead(head); err != nil {
		t.Fatalf("tree head does not verify: %v", err)
	}

	// Entries count.
	rr = doReq(mux, http.MethodGet, "/api/translog/entries", "")
	var entries struct {
		Size int64 `json:"size"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &entries); err != nil || entries.Size != 3 {
		t.Fatalf("entries = %+v err=%v", entries, err)
	}

	root := hexHash(t, head.RootHash)

	// Inclusion proof for leaf 1 verifies against the tree head root.
	rr = doReq(mux, http.MethodGet, "/api/translog/inclusion?index=1", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("inclusion: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var p translog.Proof
	if err := json.Unmarshal(rr.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if !translog.VerifyInclusion(p.LeafIndex, p.TreeSize, hexHash(t, p.LeafHash), hexHashes(t, p.AuditPath), root) {
		t.Fatal("inclusion proof from the API does not verify")
	}

	// Consistency proof 2 -> 3 verifies.
	rr = doReq(mux, http.MethodGet, "/api/translog/consistency?old_size=2", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("consistency: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var c translog.Consistency
	if err := json.Unmarshal(rr.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if !translog.VerifyConsistency(c.FirstSize, c.SecondSize, hexHash(t, c.FirstRoot), hexHash(t, c.SecondRoot), hexHashes(t, c.Proof)) {
		t.Fatal("consistency proof from the API does not verify")
	}
}

func TestTranslogAPIErrors(t *testing.T) {
	_, mux := newTranslogTestServer(t)

	cases := []struct {
		name, method, target, body string
		want                       int
	}{
		{"append_get", http.MethodGet, "/api/translog/append", "", http.StatusMethodNotAllowed},
		{"append_empty", http.MethodPost, "/api/translog/append", "", http.StatusBadRequest},
		{"inclusion_missing", http.MethodGet, "/api/translog/inclusion", "", http.StatusBadRequest},
		{"inclusion_bad", http.MethodGet, "/api/translog/inclusion?index=x", "", http.StatusBadRequest},
		{"inclusion_out_of_range", http.MethodGet, "/api/translog/inclusion?index=5", "", http.StatusNotFound},
		{"consistency_missing", http.MethodGet, "/api/translog/consistency", "", http.StatusBadRequest},
		{"consistency_too_big", http.MethodGet, "/api/translog/consistency?old_size=9", "", http.StatusBadRequest},
		{"sth_post", http.MethodPost, "/api/translog/sth", "", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := doReq(mux, tc.method, tc.target, tc.body)
			if rr.Code != tc.want {
				t.Fatalf("code = %d, want %d (body=%s)", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

// TestTranslogSeesExternalAppend proves the dashboard pulls in entries a CLI
// wrote to the same directory after the dashboard opened the log.
func TestTranslogSeesExternalAppend(t *testing.T) {
	s := NewServer()
	dir := t.TempDir()
	s.SetTranslogDir(dir)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/translog/entries", s.handleTranslogEntries)

	// First read opens the log at size 0.
	if rr := doReq(mux, http.MethodGet, "/api/translog/entries", ""); !strings.Contains(rr.Body.String(), `"size":0`) {
		t.Fatalf("initial entries = %s", rr.Body.String())
	}

	// A separate handle (the CLI) appends.
	cli, err := translog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Append([]byte("from-cli")); err != nil {
		t.Fatal(err)
	}

	rr := doReq(mux, http.MethodGet, "/api/translog/entries", "")
	var got struct {
		Size int64 `json:"size"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Size != 1 {
		t.Fatalf("size = %d, want 1 (dashboard did not refresh)", got.Size)
	}
}

func TestTranslogPermissions(t *testing.T) {
	if got := permForPath("/api/translog/append", http.MethodPost); got != rbac.PermRun {
		t.Fatalf("append permission = %q, want %q", got, rbac.PermRun)
	}
	for _, target := range []string{"/api/translog/sth", "/api/translog/inclusion", "/api/translog/consistency"} {
		if got := permForPath(target, http.MethodGet); got != rbac.PermView {
			t.Fatalf("%s permission = %q, want %q", target, got, rbac.PermView)
		}
	}
	if got := permForPath("/api/translog/inclusion", http.MethodHead); got != rbac.PermView {
		t.Fatalf("HEAD permission = %q", got)
	}
}

// TestTranslogAppendReturnsIndex pins the append response shape.
func TestTranslogAppendReturnsIndex(t *testing.T) {
	_, mux := newTranslogTestServer(t)
	rr := doReq(mux, http.MethodPost, "/api/translog/append", "x")
	var resp struct {
		Index    int64  `json:"index"`
		TreeSize int64  `json:"tree_size"`
		RootHash string `json:"root_hash"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Index != 0 || resp.TreeSize != 1 || resp.RootHash == "" {
		t.Fatalf("resp = %+v", resp)
	}
	if _, err := strconv.Atoi(resp.RootHash); err == nil {
		t.Fatalf("root hash %q is not hex", resp.RootHash)
	}
}
