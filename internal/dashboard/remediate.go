package dashboard

// remediate.go - the remediation API behind the topology inspector.
//
//	GET /api/remediate?q=<finding text>&lang=<lang>
//
// It classifies the finding text with internal/remediate and returns the
// matching playbooks: the instant virtual patches (Sift Shield, Nginx,
// Envoy) and the multi-language secure code patches (Go, Java, Node,
// Python). The data is static reference material - nothing target-specific
// is read, stored or returned - so the handler is read-only and side-effect
// free like the fleet status it complements.

import (
	"net/http"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/remediate"
)

// handleRemediate serves GET /api/remediate.
func (s *Server) handleRemediate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeFleetJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	if !sameOrigin(r) {
		writeFleetJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeFleetJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "q is required (the finding title or evidence text)"})
		return
	}
	lang := remediate.Lang(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))))

	categories := remediate.Classify(q)
	playbooks := make([]remediate.Playbook, 0, len(categories))
	for _, c := range categories {
		pb, ok := remediate.For(c)
		if !ok {
			continue
		}
		if lang != "" {
			// Keep a playbook only when the requested language is present,
			// and carry exactly that language.
			pb.Virtual = filterArtifacts(pb.Virtual, lang)
			pb.Code = filterArtifacts(pb.Code, lang)
			if len(pb.Virtual) == 0 && len(pb.Code) == 0 {
				continue
			}
		}
		playbooks = append(playbooks, pb)
	}
	writeFleetJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"query":      q,
		"categories": categories,
		"playbooks":  playbooks,
	})
}

// filterArtifacts keeps the artifacts of one language.
func filterArtifacts(in []remediate.Artifact, lang remediate.Lang) []remediate.Artifact {
	out := make([]remediate.Artifact, 0, len(in))
	for _, a := range in {
		if a.Lang == lang {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
