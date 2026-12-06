package dashboard

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/urlcheck"
)

type systemCheckItem struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|warn|fail
	Detail string `json:"detail"`
}

type systemCheckResponse struct {
	OK        bool              `json:"ok"`
	Ready     bool              `json:"ready"`
	Summary   string            `json:"summary"`
	CheckedAt string            `json:"checked_at"`
	Checks    []systemCheckItem `json:"checks"`
}

func (s *Server) handleInsightsSystemCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		insightsJSON(w, http.StatusMethodNotAllowed, systemCheckResponse{OK: false, Summary: "method not allowed"})
		return
	}
	if !sameOrigin(r) {
		insightsJSON(w, http.StatusForbidden, systemCheckResponse{OK: false, Summary: "cross-origin requests are not allowed"})
		return
	}
	res := runSystemCheck(r.Context())
	insightsJSON(w, http.StatusOK, res)
}

func runSystemCheck(ctx context.Context) systemCheckResponse {
	now := time.Now().UTC().Format(time.RFC3339)
	out := systemCheckResponse{OK: true, CheckedAt: now}
	add := func(name, status, detail string) {
		out.Checks = append(out.Checks, systemCheckItem{Name: name, Status: status, Detail: detail})
	}

	// URL check engine
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r := urlcheck.Check(ctx2, "http://accounts-google.com.verify-login.xyz/signin")
	if r.Verdict == "RISKY" {
		add("URL safety engine", "pass", "Suspicious-link detection works (sample returned RISKY).")
	} else {
		add("URL safety engine", "warn", "URL check ran but did not return expected RISKY result for sample.")
	}

	// Binary presence
	siftPath, _ := exec.LookPath("sift")
	if siftPath != "" {
		add("Sift CLI", "pass", "Found: "+siftPath)
	} else {
		add("Sift CLI", "warn", "sift command not found in PATH (dashboard still works).")
	}

	// Dashboard runtime
	add("Dashboard runtime", "pass", "Dashboard is running.")

	// OS info
	add("Runtime", "pass", runtime.GOOS+"/"+runtime.GOARCH)

	// Temp/report write check
	f, err := os.CreateTemp("", "sift-ready-*.tmp")
	if err != nil {
		add("Local write access", "warn", "Temporary file write failed: "+err.Error())
	} else {
		_ = f.Close()
		_ = os.Remove(f.Name())
		add("Local write access", "pass", "Temporary file write works.")
	}

	// Compute readiness
	fail := 0
	warn := 0
	for _, c := range out.Checks {
		if c.Status == "fail" {
			fail++
		}
		if c.Status == "warn" {
			warn++
		}
	}
	out.Ready = fail == 0
	switch {
	case fail == 0 && warn == 0:
		out.Summary = "Ready for demo."
	case fail == 0:
		out.Summary = "Ready, with minor warnings."
	default:
		out.Summary = "Not ready. Fix failed checks first."
	}
	return out
}
