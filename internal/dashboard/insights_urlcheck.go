package dashboard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/urlcheck"
)

type urlCheckRequest struct {
	URL string `json:"url"`
}

func (s *Server) handleInsightsURLCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		insightsJSON(w, http.StatusMethodNotAllowed, urlcheck.Result{OK: false, Error: "method not allowed", CheckedAt: time.Now().UTC().Format(time.RFC3339)})
		return
	}
	if !sameOrigin(r) {
		insightsJSON(w, http.StatusForbidden, urlcheck.Result{OK: false, Error: "cross-origin requests are not allowed", CheckedAt: time.Now().UTC().Format(time.RFC3339)})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req urlCheckRequest
	if err := dec.Decode(&req); err != nil {
		insightsJSON(w, http.StatusBadRequest, urlcheck.Result{OK: false, Error: "invalid JSON body: " + err.Error(), CheckedAt: time.Now().UTC().Format(time.RFC3339)})
		return
	}
	raw := strings.TrimSpace(req.URL)
	if raw == "" {
		insightsJSON(w, http.StatusBadRequest, urlcheck.Result{OK: false, Error: "url is required", CheckedAt: time.Now().UTC().Format(time.RFC3339)})
		return
	}
	res := urlcheck.Check(r.Context(), raw)
	status := http.StatusOK
	if !res.OK && res.Verdict == "INVALID" {
		status = http.StatusBadRequest
	}
	appendUrlCheckHistory(raw, res)
	insightsJSON(w, status, res)
}

// urlCheckHistoryEntry is one CI/audit-traceable record of a URL safety check.
// Append-only JSONL: each line is a self-contained JSON object.
type urlCheckHistoryEntry struct {
	CheckedAt string `json:"checked_at"`
	URL       string `json:"url"`
	Verdict   string `json:"verdict"`
	RiskLevel string `json:"risk_level"`
	RiskScore int    `json:"risk_score"`
	Host      string `json:"host,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

func urlCheckHistoryPath() string {
	return filepath.Join(authz.ConfigHome(), "url-check-history.jsonl")
}

// sensitiveQueryKey reports whether a query parameter name looks like it
// carries a credential. Matching is substring-based on the lowercase name
// for the high-signal fragments, plus an exact set for short common names.
func sensitiveQueryKey(name string) bool {
	n := strings.ToLower(name)
	for _, frag := range []string{"token", "secret", "password", "passwd", "api_key", "apikey", "auth", "session", "signature", "credential", "private"} {
		if strings.Contains(n, frag) {
			return true
		}
	}
	switch n {
	case "key", "pwd", "pass", "sig", "sid", "jwt", "code", "reset", "verify":
		return true
	}
	return false
}

// redactURLForHistory strips credentials from a URL before it is persisted
// to the history JSONL (audit P6): userinfo is removed, sensitive query
// values become REDACTED, and the fragment is dropped (it can carry OAuth
// tokens and is never needed for audit traceability). Unparseable input
// is replaced wholesale rather than persisted raw — a URL that cannot be
// parsed cannot be proven credential-free.
func redactURLForHistory(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-unparseable-url>"
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		for key := range q {
			if sensitiveQueryKey(key) {
				q.Set(key, "REDACTED")
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// appendUrlCheckHistory appends one JSONL line for CI/audit traceability.
// It never fails the request if the append itself fails.
func appendUrlCheckHistory(rawURL string, res urlcheck.Result) {
	entry := urlCheckHistoryEntry{
		CheckedAt: res.CheckedAt,
		URL:       redactURLForHistory(rawURL),
		Verdict:   res.Verdict,
		RiskLevel: res.RiskLevel,
		RiskScore: res.RiskScore,
		Host:      res.Host,
		Summary:   res.Summary,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	b = append(b, '\n')
	path := urlCheckHistoryPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	// #nosec G304 -- path is a fixed per-user history file, not attacker input.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(b)
}

// handleInsightsURLCheckHistory returns the last N URL check history records
// (newest first) for CI/audit review. Defaults to 50; capped at 1000.
func (s *Server) handleInsightsURLCheckHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		insightsJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	if !sameOrigin(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		insightsJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin requests are not allowed"})
		return
	}
	limit := 50
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	path := urlCheckHistoryPath()
	w.Header().Set("Content-Type", "application/json")
	// #nosec G304 -- path is a fixed per-user history file, not attacker input.
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			insightsJSON(w, http.StatusOK, map[string]any{"ok": true, "history": []any{}, "count": 0, "path": path})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		insightsJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var out []any
	start := 0
	if len(lines) > limit {
		start = len(lines) - limit
	}
	for i := start; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var entry urlCheckHistoryEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		out = append(out, entry)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	insightsJSON(w, http.StatusOK, map[string]any{"ok": true, "history": out, "count": len(out), "path": path})
}
