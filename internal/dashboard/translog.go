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
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/asadbekabdulboqiyev/sift/internal/translog"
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
