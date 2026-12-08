package dashboard

// Unified lifecycle timeline for one certificate (and the 360° report that
// shares its id). One request answers "where is this artifact in its life":
//
//   GET /api/timeline?id=<certificate_id>
//
// Each stage is {name, state, detail}; state is one of done, active, pending,
// failed or revoked so the UI can draw the chain without guessing.

import (
	"net/http"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/issuer"
)

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "id is required", http.StatusBadRequest)
		return
	}
	cert, ok := certStoreGet(id)
	if !ok {
		http.Error(w, "certificate not found", http.StatusNotFound)
		return
	}

	stages := []map[string]any{}
	add := func(name, state string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		stages = append(stages, map[string]any{"name": name, "state": state, "detail": detail})
	}

	add("Issued", "done", map[string]any{
		"signed_at": cert.SignedAt,
		"signer":    cert.PublicKey,
		"version":   cert.Version,
		"id":        cert.CertificateID,
	})

	if b := cert.Transparency; b != nil {
		add("STL anchored", "done", map[string]any{
			"leaf_index": b.LeafIndex,
			"tree_size":  b.TreeHead.TreeSize,
			"root_hash":  b.TreeHead.RootHash,
			"log_key":    b.TreeHead.PublicKey,
		})
		if b.Witness != nil {
			add("Witness cosigned", "done", map[string]any{"witness_key": b.Witness.WitnessKey})
		} else {
			add("Witness cosigned", "pending", map[string]any{"detail": "the tree head has no witness cosignature"})
		}
	} else {
		add("STL anchored", "pending", map[string]any{"detail": "no transparency proof is attached"})
	}

	trust := map[string]any{}
	chain, err := loadIssuerChain()
	switch {
	case err != nil:
		add("Trust verified", "failed", map[string]any{"detail": err.Error()})
	case len(chain) == 0:
		add("Trust verified", "pending", map[string]any{"detail": "no issuer statement is published"})
	default:
		at := parseCertTime(cert.SignedAt)
		usable := issuer.KeyUsable(chain, cert.PublicKey, at)
		status := ""
		for _, k := range chain[len(chain)-1].Keys {
			if k.Key == cert.PublicKey {
				status = string(k.Status)
			}
		}
		trust["key_status"] = status
		trust["sequence"] = chain[len(chain)-1].Sequence
		trust["judged_at"] = at.UTC().Format(time.RFC3339)
		if usable {
			add("Trust verified", "done", trust)
		} else {
			trust["detail"] = "the issuer statement does not explain this key at the signing time"
			add("Trust verified", "failed", trust)
		}
	}

	// Same live resolver as verify/history/latest: a stored proof counts
	// only after it verifies, and the local mark is authoritative here.
	// (Previously any non-nil embedded proof — valid or forged — flipped
	// the stage to revoked, while a proof-only store entry in a running
	// process was missed entirely.)
	revStatus := dashboardCertificateRevocationStatus(cert)
	revoked := revStatus.Revoked
	if revoked {
		detail := map[string]any{
			"certificate_id":    id,
			"source":            revStatus.Source,
			"proof_verified":    revStatus.ProofVerified,
			"revocation_logged": revStatus.Logged,
		}
		if revStatus.RevokedAt != "" {
			detail["revoked_at"] = revStatus.RevokedAt
		}
		if revStatus.Reason != "" {
			detail["reason"] = revStatus.Reason
		}
		if revStatus.ProofError != "" && !revStatus.ProofVerified {
			detail["proof_error"] = revStatus.ProofError
		}
		add("Active / Revoked", "revoked", detail)
	} else {
		detail := map[string]any{"detail": "no revocation statement"}
		if revStatus.ProofError != "" {
			detail["proof_error"] = revStatus.ProofError
		}
		add("Active / Revoked", "active", detail)
	}

	// The 360° report is a separate artifact that shares the certificate id.
	mgr := s.ensureAudit360Manager()
	if jobID := mgr.FindJobIDByCertificateID(id); jobID != "" {
		if st, ok := mgr.Get(jobID); ok {
			add("360° audit report", st.State, map[string]any{
				"job_id":     jobID,
				"target":     st.TargetURL,
				"updated_at": st.UpdatedAt.Format(time.RFC3339),
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"id":                        id,
		"stages":                    stages,
		"status":                    revStatus.Status,
		"revoked":                   revoked,
		"revocation_reason":         revStatus.Reason,
		"revoked_at":                revStatus.RevokedAt,
		"revocation_logged":         revStatus.Logged,
		"revocation_proof_verified": revStatus.ProofVerified,
	})
}

// parseCertTime parses a certificate timestamp, falling back to now so a
// malformed value never makes the key look permanently valid.
func parseCertTime(s string) time.Time {
	if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
		return ts
	}
	return time.Now()
}
