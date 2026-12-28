package dashboard

// Trust store API. The dashboard manages the same trust store the CLI uses
// ($SIFT_HOME/trust.json), so an issuer pinned in the UI is honoured by
// `sift certificate`/`sift verify` and vice versa.
//
//   GET  /api/trust          the pinned issuers, with status and windows
//   POST /api/trust/import   pin an issuer from a statement chain
//   POST /api/trust/sync     follow a newer statement for a pinned issuer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/attest"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

const maxTrustBody = 1 << 20

func trustStorePath() string {
	return filepath.Join(authz.ConfigHome(), "trust.json")
}

func (s *Server) handleTrustGet(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	entries := []map[string]any{}
	store, err := attest.LoadTrustStore(trustStorePath())
	switch {
	case err == nil:
		for _, e := range store.Entries() {
			entries = append(entries, map[string]any{
				"key":         e.Key,
				"fingerprint": attest.FingerprintHex(e.Key),
				"label":       e.Label,
				"issuer":      e.Issuer,
				"status":      e.Status,
				"not_before":  e.NotBefore,
				"not_after":   e.NotAfter,
				"sequence":    e.Sequence,
				"statement":   e.Statement,
				"added_at":    e.AddedAt,
				"accepted":    acceptedNow(store, e.Key),
			})
		}
	case errors.Is(err, os.ErrNotExist):
		store = attest.NewTrustStore()
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"format":  attest.TrustStoreFormat,
		"store":   trustStorePath(),
		"count":   store.Len(),
		"issuers": entries,
	})
}

func acceptedNow(store *attest.TrustStore, key string) bool {
	_, ok := store.LookupAt(key, time.Now())
	return ok
}

func (s *Server) handleTrustImport(w http.ResponseWriter, r *http.Request) {
	s.handleTrustPin(w, r, false)
}

func (s *Server) handleTrustSync(w http.ResponseWriter, r *http.Request) {
	s.handleTrustPin(w, r, true)
}

func (s *Server) handleTrustPin(w http.ResponseWriter, r *http.Request, requireExisting bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	var req struct {
		Statement string `json:"statement"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTrustBody))
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
	}
	var chain []issuer.Statement
	if strings.TrimSpace(req.Statement) == "" {
		// Sync without a pasted chain means "follow this dashboard's own
		// published issuer": the full chain lives in the issuer history, and a
		// single head statement cannot be verified on its own.
		if !requireExisting {
			http.Error(w, "statement is required", http.StatusBadRequest)
			return
		}
		published, perr := loadIssuerChain()
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusInternalServerError)
			return
		}
		if len(published) == 0 {
			http.Error(w, "no issuer statement is published yet", http.StatusConflict)
			return
		}
		chain = published
	} else {
		chain, err = parseStatementChain([]byte(req.Statement))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if err := issuer.VerifyChain(chain); err != nil {
		http.Error(w, "invalid statement chain: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}

	store, err := attest.LoadTrustStore(trustStorePath())
	if errors.Is(err, os.ErrNotExist) {
		store, err = attest.NewTrustStore(), nil
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if requireExisting {
		lineage := chain[0].Digest()
		found := false
		for _, e := range store.Entries() {
			if e.Lineage == lineage {
				found = true
				break
			}
		}
		if !found {
			http.Error(w, "this issuer is not pinned yet; import the statement first", http.StatusConflict)
			return
		}
	}
	res, err := issuer.PinTrust(store, chain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err := store.Save(trustStorePath()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, map[string]any{
		"ok":       true,
		"issuer":   res.Issuer,
		"sequence": res.Sequence,
		"added":    res.Added,
		"removed":  res.Removed,
		"count":    store.Len(),
	})
}

// parseStatementChain accepts the three forms the CLI accepts: one statement,
// a JSON array of statements, or JSONL.
func parseStatementChain(data []byte) ([]issuer.Statement, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, errors.New("empty statement")
	}
	if single, err := issuer.Parse([]byte(trimmed)); err == nil {
		return []issuer.Statement{single}, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var out []issuer.Statement
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	var out []issuer.Statement
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		st, err := issuer.Parse([]byte(line))
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}
