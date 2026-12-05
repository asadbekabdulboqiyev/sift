package dashboard

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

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
	insightsJSON(w, status, res)
}
