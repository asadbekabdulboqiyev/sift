package dashboard

// Transparency-log API.
//
// These endpoints expose the append-only, signed evidence log to the browser
// and to any script that speaks to the dashboard. They are deliberately thin:
// every cryptographic decision (root, inclusion, consistency) lives in
// internal/translog and is verified there, so the dashboard cannot drift from
// the CLI's notion of a valid proof.
//
//   GET  /api/translog/sth          signed tree head
//   GET  /api/translog/entries      number of entries
//   GET  /api/translog/inclusion?index=N   inclusion proof for leaf N
//   GET  /api/translog/consistency?old_size=N  proof that size N is a prefix
//   POST /api/translog/append       append a body of evidence, returns its index
//   POST /api/translog/anchor      anchor an artifact {kind,id,artifact(base64)}
//   POST /api/translog/verify-anchor   prove an artifact is anchored
//   GET  /api/translog/anchors      list anchored artifacts

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
	"github.com/asadbekabdulboqiyev/sift/internal/transparency"
)

// translogInstance returns the process-wide log, opening it on first use.
func (s *Server) translogInstance() (*translog.Log, error) {
	s.translogMu.Lock()
	defer s.translogMu.Unlock()
	if s.translogLog != nil {
		return s.translogLog, nil
	}
	dir := s.translogDir
	if dir == "" {
		dir = translog.DefaultDir()
	}
	l, err := translog.Open(dir)
	if err != nil {
		return nil, err
	}
	s.translogLog = l
	return l, nil
}

// translogFresh returns the log after pulling in entries written by another
// process (a CLI, or a second dashboard), so reads are not stale.
func (s *Server) translogFresh() (*translog.Log, error) {
	l, err := s.translogInstance()
	if err != nil {
		return nil, err
	}
	if err := l.Refresh(); err != nil {
		return nil, err
	}
	return l, nil
}

// transparencyConfig is the server's transparency policy: the environment
// flags, with the log and witness directories this server is configured to
// use. It never creates a log.
func (s *Server) transparencyConfig() transparency.Config {
	c := transparency.FromEnv()
	s.translogMu.Lock()
	dir, wdir := s.translogDir, s.witnessDir
	s.translogMu.Unlock()
	if dir != "" {
		c.LogDir = dir
		if wdir == "" {
			wdir = filepath.Join(dir, "witness")
		}
	}
	if wdir != "" {
		c.WitnessDir = wdir
	}
	return c
}

func requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (s *Server) handleTranslogSTH(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, l.TreeHead())
}

func (s *Server) handleTranslogEntries(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]int64{"size": l.Size()})
}

func (s *Server) handleTranslogInclusion(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	index, err := strconv.ParseInt(r.URL.Query().Get("index"), 10, 64)
	if err != nil || index < 0 {
		http.Error(w, "index must be a non-negative integer", http.StatusBadRequest)
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p, err := l.InclusionProof(index)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, p)
}

func (s *Server) handleTranslogConsistency(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	oldSize, err := strconv.ParseInt(r.URL.Query().Get("old_size"), 10, 64)
	if err != nil || oldSize < 0 {
		http.Error(w, "old_size must be a non-negative integer", http.StatusBadRequest)
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c, err := l.ConsistencyProof(oldSize)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, c)
}

func (s *Server) handleTranslogAppend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAPIRequestBody))
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	if len(body) == 0 {
		http.Error(w, "empty body: nothing to append", http.StatusBadRequest)
		return
	}
	l, err := s.translogInstance()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	index, err := l.Append(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	head := l.TreeHead()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]any{
		"index":     index,
		"tree_size": head.TreeSize,
		"root_hash": head.RootHash,
	})
}

// anchorRequest carries an artifact to anchor. The artifact travels base64 so
// arbitrary bytes (JSON, PDF, evidence) survive the JSON transport unchanged.
type anchorRequest struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Artifact string `json:"artifact"`
}

func decodeAnchorRequest(w http.ResponseWriter, r *http.Request) (anchorRequest, []byte, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return anchorRequest{}, nil, false
	}
	var req anchorRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIRequestBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return anchorRequest{}, nil, false
	}
	artifact, err := base64.StdEncoding.DecodeString(req.Artifact)
	if err != nil || len(artifact) == 0 {
		http.Error(w, "artifact must be non-empty base64", http.StatusBadRequest)
		return anchorRequest{}, nil, false
	}
	return req, artifact, true
}

func (s *Server) handleTranslogAnchor(w http.ResponseWriter, r *http.Request) {
	req, artifact, ok := decodeAnchorRequest(w, r)
	if !ok {
		return
	}
	l, err := s.translogInstance()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	index, anchor, err := l.Anchor(req.Kind, req.ID, artifact)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]any{"index": index, "anchor": anchor})
}

func (s *Server) handleTranslogVerifyAnchor(w http.ResponseWriter, r *http.Request) {
	_, artifact, ok := decodeAnchorRequest(w, r)
	if !ok {
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Validate the tree head against the log's own key: a dashboard client
	// trusts this server, and an external verifier can pin the key from the
	// returned tree head instead.
	st, err := l.VerifyAnchor(artifact, l.PublicKey())
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, st)
}

func (s *Server) handleTranslogAnchors(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, l.Anchors())
}

// witnessDirOrDefault is where the dashboard's witness keeps its key and state.
func (s *Server) witnessDirOrDefault() string {
	s.translogMu.Lock()
	dir := s.witnessDir
	s.translogMu.Unlock()
	if dir != "" {
		return dir
	}
	return filepath.Join(translog.DefaultDir(), "witness")
}

func hexToHashes(in []string) ([]translog.Hash, bool) {
	out := make([]translog.Hash, 0, len(in))
	for _, s := range in {
		var h translog.Hash
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != translog.HashSize {
			return nil, false
		}
		copy(h[:], b)
		out = append(out, h)
	}
	return out, true
}

func (s *Server) handleTranslogWitnessState(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	wt, err := translog.OpenWitness(s.witnessDirOrDefault())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	st, ok, err := wt.State()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		writeJSON(w, map[string]any{"cosigned": false, "witness_key": hex.EncodeToString(wt.PublicKey())})
		return
	}
	writeJSON(w, map[string]any{"cosigned": true, "witness_key": hex.EncodeToString(wt.PublicKey()), "state": st})
}

func (s *Server) handleTranslogWitnessCosign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	wt, err := translog.OpenWitness(s.witnessDirOrDefault())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	head := l.TreeHead()
	var proof []translog.Hash
	if st, ok, err := wt.State(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	} else if ok && head.TreeSize > st.TreeHead.TreeSize {
		c, err := l.ConsistencyProof(st.TreeHead.TreeSize)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var okProof bool
		proof, okProof = hexToHashes(c.Proof)
		if !okProof {
			http.Error(w, "bad consistency proof", http.StatusInternalServerError)
			return
		}
	}
	cosig, err := wt.Cosign(head, proof)
	if err != nil {
		// A fork or rollback is a conflict, not a server bug: the witness is
		// doing exactly its job by refusing.
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, cosig)
}

// handleTranslogBundle exports a portable inclusion proof for an anchor,
// addressed by leaf index or by the artifact's SHA-256 digest. The bundle
// verifies offline, so it is how a recipient without this log checks the
// claim. witness=1 attaches a witness cosignature over the exported head.
func (s *Server) handleTranslogBundle(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	l, err := s.translogFresh()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	var idx int64
	if raw := strings.TrimSpace(q.Get("index")); raw != "" {
		n, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || n < 0 {
			http.Error(w, "index must be a non-negative integer", http.StatusBadRequest)
			return
		}
		idx = n
	} else if digest := strings.TrimSpace(q.Get("sha256")); digest != "" {
		idxs := l.FindAnchors(digest)
		if len(idxs) == 0 {
			http.Error(w, "no anchor for that digest", http.StatusNotFound)
			return
		}
		idx = idxs[len(idxs)-1]
	} else {
		http.Error(w, "index or sha256 is required", http.StatusBadRequest)
		return
	}

	var head *translog.TreeHead
	var cosig *translog.Cosignature
	if q.Get("witness") == "1" {
		wt, err := translog.OpenWitness(s.witnessDirOrDefault())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		h := l.TreeHead()
		var proof []translog.Hash
		if st, ok, err := wt.State(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		} else if ok && h.TreeSize > st.TreeHead.TreeSize {
			cons, err := l.ConsistencyProof(st.TreeHead.TreeSize)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var okProof bool
			proof, okProof = hexToHashes(cons.Proof)
			if !okProof {
				http.Error(w, "bad consistency proof", http.StatusInternalServerError)
				return
			}
		}
		c, err := wt.Cosign(h, proof)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		head, cosig = &h, &c
	}

	b, err := l.Bundle(idx, head, cosig)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, b)
}
