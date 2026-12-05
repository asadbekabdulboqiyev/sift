package dashboard

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/urlcheck"
)

var urlVerdictStoreMu sync.Mutex
var urlVerdictStore = map[string]urlcheck.SignedVerdict{}

func urlVerdictStorePath() string {
	return filepath.Join(authz.ConfigHome(), "url-verdicts.json")
}
func loadSignedURLVerdictStoreLocked() {
	if len(urlVerdictStore) > 0 {
		return
	}
	b, err := os.ReadFile(urlVerdictStorePath())
	if err != nil {
		return
	}
	var items []urlcheck.SignedVerdict
	if err := json.Unmarshal(b, &items); err != nil {
		return
	}
	for _, v := range items {
		if strings.TrimSpace(v.VerdictID) != "" {
			urlVerdictStore[v.VerdictID] = v
		}
	}
}
func persistSignedURLVerdictStoreLocked() {
	items := make([]urlcheck.SignedVerdict, 0, len(urlVerdictStore))
	for _, v := range urlVerdictStore {
		items = append(items, v)
	}
	if len(items) > 200 {
		items = items[len(items)-200:]
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(urlVerdictStorePath()), 0o700)
	_ = os.WriteFile(urlVerdictStorePath(), b, 0o600)
}
func storeSignedURLVerdict(v urlcheck.SignedVerdict) {
	urlVerdictStoreMu.Lock()
	defer urlVerdictStoreMu.Unlock()
	loadSignedURLVerdictStoreLocked()
	urlVerdictStore[v.VerdictID] = v
	if len(urlVerdictStore) > 200 {
		for k := range urlVerdictStore {
			delete(urlVerdictStore, k)
			break
		}
	}
	persistSignedURLVerdictStoreLocked()
}
func getSignedURLVerdict(id string) (urlcheck.SignedVerdict, bool) {
	urlVerdictStoreMu.Lock()
	defer urlVerdictStoreMu.Unlock()
	loadSignedURLVerdictStoreLocked()
	v, ok := urlVerdictStore[id]
	return v, ok
}

type urlCheckSignRequest struct {
	Result *urlcheck.Result `json:"result,omitempty"`
	URL    string           `json:"url,omitempty"`
}

func (s *Server) handleInsightsURLCheckSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		insightsJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		insightsJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	var rawBody map[string]json.RawMessage
	if err := dec.Decode(&rawBody); err != nil {
		insightsJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body: " + err.Error()})
		return
	}
	var req urlCheckSignRequest
	if b, ok := rawBody["result"]; ok {
		_ = json.Unmarshal(b, &req.Result)
	}
	if b, ok := rawBody["url"]; ok {
		_ = json.Unmarshal(b, &req.URL)
	}
	// Prefer server-side recompute to avoid signing tampered client-supplied verdicts.
	targetURL := strings.TrimSpace(req.URL)
	if targetURL == "" && req.Result != nil {
		targetURL = strings.TrimSpace(req.Result.NormalizedURL)
		if targetURL == "" {
			targetURL = strings.TrimSpace(req.Result.FinalURL)
		}
	}
	if targetURL == "" {
		// Accept a raw urlcheck.Result body for convenience (must contain URL).
		var direct urlcheck.Result
		if b, err := json.Marshal(rawBody); err == nil {
			_ = json.Unmarshal(b, &direct)
		}
		targetURL = strings.TrimSpace(direct.NormalizedURL)
		if targetURL == "" {
			targetURL = strings.TrimSpace(direct.FinalURL)
		}
	}
	if targetURL == "" {
		insightsJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "result or url is required"})
		return
	}
	res := urlcheck.Check(r.Context(), targetURL)
	if strings.TrimSpace(res.NormalizedURL) == "" {
		insightsJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "URL check result is missing normalized_url"})
		return
	}
	keyPath := filepath.Join(authz.ConfigHome(), "urlcheck-verdict-key.pem")
	signed, err := urlcheck.SignResult(res, keyPath)
	if err != nil {
		insightsJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	storeSignedURLVerdict(signed)
	insightsJSON(w, http.StatusOK, map[string]any{"ok": true, "signed_verdict": signed, "verify_id": signed.VerdictID, "issued_at": time.Now().UTC().Format(time.RFC3339)})
}

func (s *Server) handleInsightsURLCheckVerdictGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		insightsJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		insightsJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		insightsJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "id is required"})
		return
	}
	v, ok := getSignedURLVerdict(id)
	if !ok {
		insightsJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "signed verdict not found on this dashboard"})
		return
	}
	insightsJSON(w, http.StatusOK, map[string]any{"ok": true, "signed_verdict": v})
}

func (s *Server) handleInsightsURLCheckVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		insightsJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		insightsJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	var v urlcheck.SignedVerdict
	if err := dec.Decode(&v); err != nil {
		insightsJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body: " + err.Error()})
		return
	}
	vr := urlcheck.VerifySignedVerdict(v)
	insightsJSON(w, http.StatusOK, vr)
}
