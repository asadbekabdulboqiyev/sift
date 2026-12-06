package dashboard

import (
	"encoding/base64"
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
	s.SetWitnessDir(t.TempDir())
	mux := http.NewServeMux()
	mux.HandleFunc("/api/translog/sth", s.handleTranslogSTH)
	mux.HandleFunc("/api/translog/entries", s.handleTranslogEntries)
	mux.HandleFunc("/api/translog/inclusion", s.handleTranslogInclusion)
	mux.HandleFunc("/api/translog/consistency", s.handleTranslogConsistency)
	mux.HandleFunc("/api/translog/append", s.handleTranslogAppend)
	mux.HandleFunc("/api/translog/anchor", s.handleTranslogAnchor)
	mux.HandleFunc("/api/translog/verify-anchor", s.handleTranslogVerifyAnchor)
	mux.HandleFunc("/api/translog/anchors", s.handleTranslogAnchors)
	mux.HandleFunc("/api/translog/witness", s.handleTranslogWitnessState)
	mux.HandleFunc("/api/translog/witness/cosign", s.handleTranslogWitnessCosign)
	mux.HandleFunc("/api/translog/bundle", s.handleTranslogBundle)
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

func anchorBody(kind, id string, artifact []byte) string {
	b, _ := json.Marshal(map[string]string{
		"kind":     kind,
		"id":       id,
		"artifact": base64.StdEncoding.EncodeToString(artifact),
	})
	return string(b)
}

func TestTranslogAnchorAPI(t *testing.T) {
	_, mux := newTranslogTestServer(t)
	artifact := []byte(`{"certificate":"signed","id":"c1"}`)

	rr := doReq(mux, http.MethodPost, "/api/translog/anchor", anchorBody("certificate", "c1", artifact))
	if rr.Code != http.StatusCreated {
		t.Fatalf("anchor: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		Index  int64           `json:"index"`
		Anchor translog.Anchor `json:"anchor"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Index != 0 || created.Anchor.SHA256 != translog.ArtifactDigest(artifact) {
		t.Fatalf("created = %+v", created)
	}

	rr = doReq(mux, http.MethodGet, "/api/translog/anchors", "")
	var list []translog.IndexedAnchor
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Anchor.ID != "c1" {
		t.Fatalf("anchors = %+v", list)
	}

	verify := func(artifact []byte) translog.AnchorStatus {
		body, _ := json.Marshal(map[string]string{"artifact": base64.StdEncoding.EncodeToString(artifact)})
		rr := doReq(mux, http.MethodPost, "/api/translog/verify-anchor", string(body))
		if rr.Code != http.StatusOK {
			t.Fatalf("verify-anchor: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var st translog.AnchorStatus
		if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	if st := verify(artifact); !st.Anchored || !st.Verified {
		t.Fatalf("matching artifact = %+v", st)
	}
	if st := verify([]byte("other")); st.Anchored {
		t.Fatalf("unrelated artifact reported anchored: %+v", st)
	}
}

func TestTranslogAnchorAPIErrors(t *testing.T) {
	_, mux := newTranslogTestServer(t)
	cases := []struct {
		name, method, target, body string
		want                       int
	}{
		{"anchor_get", http.MethodGet, "/api/translog/anchor", "", http.StatusMethodNotAllowed},
		{"anchor_bad_json", http.MethodPost, "/api/translog/anchor", "{", http.StatusBadRequest},
		{"anchor_empty", http.MethodPost, "/api/translog/anchor", `{"artifact":""}`, http.StatusBadRequest},
		{"anchor_bad_base64", http.MethodPost, "/api/translog/anchor", `{"artifact":"!!!"}`, http.StatusBadRequest},
		{"verify_get", http.MethodGet, "/api/translog/verify-anchor", "", http.StatusMethodNotAllowed},
		{"anchors_post", http.MethodPost, "/api/translog/anchors", "", http.StatusMethodNotAllowed},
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

func TestTranslogWitnessAPI(t *testing.T) {
	_, mux := newTranslogTestServer(t)

	rr := doReq(mux, http.MethodGet, "/api/translog/witness", "")
	var initial struct {
		Cosigned   bool   `json:"cosigned"`
		WitnessKey string `json:"witness_key"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if initial.Cosigned || initial.WitnessKey == "" {
		t.Fatalf("initial witness = %+v", initial)
	}

	for _, d := range []string{"a", "b"} {
		if rr := doReq(mux, http.MethodPost, "/api/translog/append", d); rr.Code != http.StatusCreated {
			t.Fatalf("append: %d", rr.Code)
		}
	}

	cosign := func() translog.Cosignature {
		rr := doReq(mux, http.MethodPost, "/api/translog/witness/cosign", "")
		if rr.Code != http.StatusOK {
			t.Fatalf("cosign: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var c translog.Cosignature
		if err := json.Unmarshal(rr.Body.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	c := cosign()
	if c.TreeSize != 2 {
		t.Fatalf("cosigned size = %d, want 2", c.TreeSize)
	}
	if err := translog.VerifyCosignature(c); err != nil {
		t.Fatalf("cosignature does not verify: %v", err)
	}

	// Growth goes through the consistency-proof path.
	if rr := doReq(mux, http.MethodPost, "/api/translog/append", "c"); rr.Code != http.StatusCreated {
		t.Fatalf("append: %d", rr.Code)
	}
	if c2 := cosign(); c2.TreeSize != 3 {
		t.Fatalf("cosigned size = %d, want 3", c2.TreeSize)
	}

	rr = doReq(mux, http.MethodGet, "/api/translog/witness", "")
	var st struct {
		Cosigned bool                  `json:"cosigned"`
		State    translog.WitnessState `json:"state"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Cosigned || st.State.TreeHead.TreeSize != 3 {
		t.Fatalf("witness state = %+v", st)
	}
}

func TestTranslogWitnessRefusesFork(t *testing.T) {
	s := NewServer()
	logDir := t.TempDir()
	witDir := t.TempDir()
	s.SetTranslogDir(logDir)
	s.SetWitnessDir(witDir)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/translog/append", s.handleTranslogAppend)
	mux.HandleFunc("/api/translog/witness/cosign", s.handleTranslogWitnessCosign)
	mux.HandleFunc("/api/translog/bundle", s.handleTranslogBundle)

	if rr := doReq(mux, http.MethodPost, "/api/translog/append", "one"); rr.Code != http.StatusCreated {
		t.Fatalf("append: %d", rr.Code)
	}

	// The witness first cosigns a DIFFERENT log, pinning that log's key.
	w, err := translog.OpenWitness(witDir)
	if err != nil {
		t.Fatal(err)
	}
	other, err := translog.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Append([]byte("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Cosign(other.TreeHead(), nil); err != nil {
		t.Fatal(err)
	}

	// Cosigning this dashboard's log now conflicts: different log identity.
	rr := doReq(mux, http.MethodPost, "/api/translog/witness/cosign", "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("fork cosign = %d, want 409 (body=%s)", rr.Code, rr.Body.String())
	}
}

func TestTranslogWitnessMethodErrors(t *testing.T) {
	_, mux := newTranslogTestServer(t)
	if rr := doReq(mux, http.MethodPost, "/api/translog/witness", ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST witness state = %d", rr.Code)
	}
	if rr := doReq(mux, http.MethodGet, "/api/translog/witness/cosign", ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET cosign = %d", rr.Code)
	}
}

func TestTranslogBundleAPI(t *testing.T) {
	_, mux := newTranslogTestServer(t)
	artifact := []byte(`{"certificate_id":"ss-cert-bundle"}`)
	b64 := base64.StdEncoding.EncodeToString(artifact)

	if rr := doReq(mux, http.MethodPost, "/api/translog/append", "noise"); rr.Code != http.StatusCreated {
		t.Fatalf("append: %d", rr.Code)
	}
	anchorBody := `{"kind":"certificate","id":"ss-cert-bundle","artifact":"` + b64 + `"}`
	rr := doReq(mux, http.MethodPost, "/api/translog/anchor", anchorBody)
	if rr.Code != http.StatusCreated {
		t.Fatalf("anchor: %d %s", rr.Code, rr.Body.String())
	}
	var anchored struct {
		Index int64 `json:"index"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &anchored); err != nil {
		t.Fatal(err)
	}

	// Witness cosigning is part of the exported proof.
	if rr := doReq(mux, http.MethodPost, "/api/translog/witness/cosign", ""); rr.Code != http.StatusOK {
		t.Fatalf("cosign: %d %s", rr.Code, rr.Body.String())
	}

	digest := translog.ArtifactDigest(artifact)
	for _, path := range []string{
		"/api/translog/bundle?index=" + strconv.FormatInt(anchored.Index, 10) + "&witness=1",
		"/api/translog/bundle?sha256=" + digest + "&witness=1",
	} {
		rr := doReq(mux, http.MethodGet, path, "")
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rr.Code, rr.Body.String())
		}
		var b translog.Bundle
		if err := json.Unmarshal(rr.Body.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
		if !b.Witnessed() {
			t.Fatalf("%s: bundle has no witness cosignature", path)
		}
		if err := translog.VerifyBundle(b, artifact, nil, nil, true); err != nil {
			t.Fatalf("%s: bundle does not verify offline: %v", path, err)
		}
	}

	// Guards.
	if rr := doReq(mux, http.MethodGet, "/api/translog/bundle", ""); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing selector = %d, want 400", rr.Code)
	}
	if rr := doReq(mux, http.MethodGet, "/api/translog/bundle?sha256="+strings.Repeat("0", 64), ""); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown digest = %d, want 404", rr.Code)
	}
	if rr := doReq(mux, http.MethodPost, "/api/translog/bundle?index=0", ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", rr.Code)
	}
}
