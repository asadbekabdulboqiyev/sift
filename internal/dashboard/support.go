package dashboard

// support.go - the System Health & Support API.
//
//	GET /api/support/diagnose[?auto_repair=1]  classify operational failures
//	GET /api/support/bundle                    a scrubbed .tar.gz download
//	GET /api/support/watchdog                  recent recovery events
//
// All three are authenticated like every other /api route and return no
// secret: the diagnostics carry no file contents, the watchdog events are
// structured decisions, and every bundle file passes internal/support's
// zero-secret scrubber before it is written.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/support"
)

// supportJSON writes a JSON response.
func supportJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// supportMethodOnly enforces one HTTP method and reports whether it passed.
func supportMethodOnly(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	supportJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	return false
}

// handleSupportDiagnose classifies local failures, optionally repairing them.
func (s *Server) handleSupportDiagnose(w http.ResponseWriter, r *http.Request) {
	if !supportMethodOnly(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	in, err := support.InspectHome(authz.ConfigHome(), time.Now().UTC())
	if err != nil {
		supportJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	diagnoses := support.Diagnose(in)
	var repairs []support.RepairOutcome
	if r.URL.Query().Get("auto_repair") == "1" {
		repairs = support.AutoRepair(diagnoses)
	}
	if repairs == nil {
		repairs = []support.RepairOutcome{}
	}
	if diagnoses == nil {
		diagnoses = []support.Diagnosis{}
	}
	supportJSON(w, http.StatusOK, map[string]any{"diagnoses": diagnoses, "repairs": repairs})
}

// handleSupportBundle streams a sanitized support archive.
func (s *Server) handleSupportBundle(w http.ResponseWriter, r *http.Request) {
	if !supportMethodOnly(w, r, http.MethodGet) {
		return
	}
	now := time.Now().UTC()
	home := authz.ConfigHome()
	in, err := support.InspectHome(home, now)
	if err != nil {
		supportJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	diagnostics, err := json.MarshalIndent(support.Diagnose(in), "", "  ")
	if err != nil {
		supportJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	files := []support.BundleFile{{Name: "diagnostics.json", Content: diagnostics}}
	for _, name := range []string{"authz.json", "trust.json", "shield-status.json", "audit.jsonl", "watchdog-events.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(home, name)) // #nosec G304 -- fixed names under SIFT_HOME
		if err != nil {
			continue
		}
		if len(raw) > 1<<20 {
			raw = raw[len(raw)-(1<<20):]
		}
		files = append(files, support.BundleFile{Name: "home/" + name, Content: raw})
	}
	var buf bytes.Buffer
	manifest, err := support.WriteBundle(&buf, support.BundleInput{Now: now, System: support.System(), Files: files})
	if err != nil {
		supportJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", support.BundleFilename(now)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Bundle-Redactions", fmt.Sprintf("%d", manifest.Redactions))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// handleSupportWatchdog returns the watchdog's recovery events, newest first.
func (s *Server) handleSupportWatchdog(w http.ResponseWriter, r *http.Request) {
	if !supportMethodOnly(w, r, http.MethodGet) {
		return
	}
	raw, err := os.ReadFile(filepath.Join(authz.ConfigHome(), "watchdog-events.jsonl")) // #nosec G304 -- fixed path under SIFT_HOME
	events := []support.RecoveryEvent{}
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ev support.RecoveryEvent
			if json.Unmarshal([]byte(line), &ev) == nil {
				events = append(events, ev)
			}
		}
	} else if !os.IsNotExist(err) {
		supportJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if len(events) > 200 {
		events = events[len(events)-200:]
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	supportJSON(w, http.StatusOK, map[string]any{"events": events, "count": len(events)})
}
