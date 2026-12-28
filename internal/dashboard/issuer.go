package dashboard

// Issuer identity API. The dashboard publishes its own signed issuer statement
// (the chain lives in $SIFT_HOME/issuer-history.jsonl) and can rotate its
// certificate signing key while keeping the history verifiable.
//
//   GET  /api/issuer          current statement, chain length, key list
//   POST /api/issuer          publish a statement that extends the chain
//   POST /api/issuer/rotate   rotate the dashboard's certificate key

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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

const maxIssuerBody = 1 << 20

func issuerHistoryPath() string {
	return filepath.Join(authz.ConfigHome(), "issuer-history.jsonl")
}

// loadIssuerChain reads the published chain, oldest first.
func loadIssuerChain() ([]issuer.Statement, error) {
	data, err := os.ReadFile(filepath.Clean(issuerHistoryPath())) // #nosec G304 -- application-managed state file
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []issuer.Statement
	for _, line := range strings.Split(string(data), "\n") {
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

// appendIssuerStatement persists one statement at the end of the chain.
func appendIssuerStatement(st issuer.Statement) error {
	if err := os.MkdirAll(authz.ConfigHome(), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Clean(issuerHistoryPath()), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304
	if err != nil {
		return err
	}
	if _, err := f.Write(append(st.Marshal(), '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// issuerSummary renders the current chain state for the API.
func issuerSummary() (map[string]any, error) {
	chain, err := loadIssuerChain()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"published": false, "chain_length": len(chain)}
	if len(chain) == 0 {
		return out, nil
	}
	if err := issuer.VerifyChain(chain); err != nil {
		out["chain_error"] = err.Error()
	}
	cur := chain[len(chain)-1]
	keys := make([]map[string]any, 0, len(cur.Keys))
	for _, k := range cur.Keys {
		keys = append(keys, map[string]any{
			"key":    k.Key,
			"status": string(k.Status),
			"usable": cur.KeyUsableAt(k.Key, time.Now()),
			"note":   k.Note,
		})
	}
	out["published"] = true
	out["statement"] = cur
	out["digest"] = cur.Digest()
	out["issuer"] = cur.Issuer
	out["sequence"] = cur.Sequence
	out["keys"] = keys
	return out, nil
}

// handleIssuerGet returns the current issuer identity.
func (s *Server) handleIssuerGet(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	sum, err := issuerSummary()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, sum)
}

// handleIssuerPublish appends a statement that extends the published chain.
func (s *Server) handleIssuerPublish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIssuerBody))
	if err != nil {
		http.Error(w, "unable to read body", http.StatusBadRequest)
		return
	}
	st, err := issuer.Parse(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	chain, err := loadIssuerChain()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := issuer.VerifyChain(append(append([]issuer.Statement(nil), chain...), st)); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := appendIssuerStatement(st); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, map[string]any{"ok": true, "sequence": st.Sequence, "digest": st.Digest()})
}

// handleIssuerPublishOwn publishes the dashboard's current signing key as the
// first statement when nothing is published yet. It never rewrites history: a
// non-empty chain is returned unchanged.
func (s *Server) handleIssuerPublishOwn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
		Label  string `json:"label,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxIssuerBody)).Decode(&req)

	chain, err := loadIssuerChain()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(chain) > 0 {
		cur := chain[len(chain)-1]
		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, map[string]any{"ok": true, "sequence": cur.Sequence, "digest": cur.Digest(), "already_published": true})
		return
	}

	kp, _, err := attest.LoadOrCreateKeypairPEM(dashboardCertificateKeyPath())
	if err != nil {
		http.Error(w, "unable to load the signing key", http.StatusInternalServerError)
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "Sift dashboard"
	}
	st, err := issuer.Sign(kp, issuer.Statement{
		Issuer:   label,
		Sequence: 0,
		Keys:     []issuer.Key{{Key: hex.EncodeToString(kp.Public), Status: issuer.StatusActive, Note: req.Reason}},
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := st.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := appendIssuerStatement(st); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, map[string]any{"ok": true, "sequence": st.Sequence, "digest": st.Digest()})
}

// handleIssuerRotate rotates the dashboard's certificate signing key: it mints
// a new key, signs a statement that retires the old one, swaps the key file,
// and archives the old key so old certificates can still be revoked.
func (s *Server) handleIssuerRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "cross-origin requests are not allowed", http.StatusForbidden)
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxIssuerBody)).Decode(&req)

	// Serialize with issuance: the key file must not change mid-sign.
	certificateIssueMu.Lock()
	defer certificateIssueMu.Unlock()

	oldKP, _, err := attest.LoadOrCreateKeypairPEM(dashboardCertificateKeyPath())
	if err != nil {
		http.Error(w, "unable to load the current key", http.StatusInternalServerError)
		return
	}
	chain, err := loadIssuerChain()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	oldHex := hex.EncodeToString(oldKP.Public)
	now := time.Now()

	var prev *issuer.Statement
	if len(chain) > 0 {
		prev = &chain[len(chain)-1]
		if err := issuer.VerifyChain(chain); err != nil {
			http.Error(w, "issuer chain is invalid: "+err.Error(), http.StatusConflict)
			return
		}
		if !prev.KeyUsableAt(oldHex, now) {
			http.Error(w, "the dashboard's key is not active in the published statement", http.StatusConflict)
			return
		}
	}

	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	newHex := hex.EncodeToString(newPub)

	// Build the next key set: the previous one with the dashboard key retired,
	// plus the new key as active. Without a previous statement the old key is
	// still recorded (as superseded) so the history explains old certificates.
	keys := make([]issuer.Key, 0, len(chain)+2)
	if prev != nil {
		for _, k := range prev.Keys {
			if k.Key == oldHex {
				k.Status = issuer.StatusSuperseded
			}
			keys = append(keys, k)
		}
	} else {
		keys = append(keys, issuer.Key{Key: oldHex, Status: issuer.StatusSuperseded})
	}
	keys = append(keys, issuer.Key{Key: newHex, Status: issuer.StatusActive, Note: req.Reason})
	var seq int64
	var prevHash string
	if prev != nil {
		seq, prevHash = prev.Sequence+1, prev.Digest()
	}
	st, err := issuer.Sign(oldKP, issuer.Statement{
		Issuer:       issuerLabel(prev),
		Sequence:     seq,
		PreviousHash: prevHash,
		Keys:         keys,
		IssuedAt:     now.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	newChain := append(append([]issuer.Statement(nil), chain...), st)
	if err := issuer.VerifyChain(newChain); err != nil {
		http.Error(w, "rotation is not a valid extension: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Archive the old key first, then publish and swap. A failure after the
	// archive leaves the old key recoverable by name.
	archive := dashboardCertificateKeyPath() + "." + oldHex[:16] + ".pem"
	if err := os.Rename(dashboardCertificateKeyPath(), archive); err != nil {
		http.Error(w, "unable to archive the old key", http.StatusInternalServerError)
		return
	}
	if err := attest.SaveKeypairPEM(&attest.Keypair{Public: newPub, Private: newPriv}, dashboardCertificateKeyPath()); err != nil {
		_ = os.Rename(archive, dashboardCertificateKeyPath())
		http.Error(w, "unable to write the new key", http.StatusInternalServerError)
		return
	}
	if err := appendIssuerStatement(st); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, map[string]any{
		"ok":          true,
		"sequence":    st.Sequence,
		"new_key":     newHex,
		"old_key":     oldHex,
		"archived_at": archive,
	})
}

func issuerLabel(prev *issuer.Statement) string {
	if prev != nil && prev.Issuer != "" {
		return prev.Issuer
	}
	return "Sift dashboard"
}
