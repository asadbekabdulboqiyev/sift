package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/app"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner"
	"github.com/asadbekabdulboqiyev/sift/internal/scanner/templates"
)

// templates_handler.go — POST /api/templates/run: execute ONE operator-
// supplied YAML detection template (pasted in the request body, never a
// server filesystem path) through the same authorization gate as the
// pentest surface. Templates can send arbitrary methods/bodies, so this
// is an offensive operation: OpPentest ticket required, decision
// audit-logged, every request through the dial-controlled guard.

const templatesMaxRequestBody = 32 << 10

// TemplatesRunRequest is the POST body for /api/templates/run.
type TemplatesRunRequest struct {
	Target     string `json:"target"`
	Authorized string `json:"authorized,omitempty"`
	Template   string `json:"template"`
}

// TemplatesRunResult is the /api/templates/run response. It doubles as the
// templates report the certificate endpoint accepts: the field names and types
// match `sift templates --json` (target, templates, found, findings,
// started_at, duration), so the browser can pass it straight through.
type TemplatesRunResult struct {
	OK        bool                    `json:"ok"`
	Target    string                  `json:"target"`
	Template  string                  `json:"template"`
	Templates int                     `json:"templates"`
	Found     int                     `json:"found"`
	Findings  []scanner.Vulnerability `json:"findings"`
	Errors    []string                `json:"errors,omitempty"`
	StartedAt time.Time               `json:"started_at"`
	Duration  time.Duration           `json:"duration"`
}

func (s *Server) handleTemplatesRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		owaspWriteError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !sameOrigin(r) {
		owaspWriteError(w, http.StatusForbidden, "cross-origin requests are not allowed")
		return
	}
	select {
	case s.owaspSem <- struct{}{}:
	default:
		owaspWriteError(w, http.StatusConflict, "a scan is already running — wait for it to finish")
		return
	}
	defer func() { <-s.owaspSem }()

	r.Body = http.MaxBytesReader(w, r.Body, templatesMaxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req TemplatesRunRequest
	if err := dec.Decode(&req); err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	parsed, err := owaspValidateTarget(req.Target)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := parsed.String()

	tmpl, err := templates.Parse([]byte(req.Template))
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	decision, err := pentestGate(target, req.Authorized)
	if err != nil {
		code, msg := gateHTTPError(err)
		owaspWriteError(w, code, msg)
		return
	}
	auditErr := pentestAudit(authz.Entry{Action: authz.OpPentest.String(), Targets: []string{target}, Actor: auditActor(r.Context()), IPs: decision.IPs, Class: decision.Class, Allowed: decision.Allowed, Rule: decision.Rule, Reason: decision.Reason, Argv: []string{"Sift dashboard", "POST /api/templates/run"}})
	if !decision.Allowed {
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "denied": true, "reason": reason})
		return
	}
	if auditErr != nil {
		owaspWriteError(w, http.StatusInternalServerError, "cannot record the authorization decision: "+auditErr.Error())
		return
	}

	scope := app.ScanScope(false, nil, owaspScopeHost(parsed))
	gate, err := app.NewScanGuard(scope, false, false, false, scanner.DefaultRPS, scanner.DefaultMaxRequests, scanner.DefaultTimeout, decision.ClassValue)
	if err != nil {
		owaspWriteError(w, http.StatusBadRequest, "invalid probe policy: "+err.Error())
		return
	}

	// startedMono keeps the monotonic clock reading: time.Now().UTC() strips
	// it, and the wall clock on some platforms (Windows) is coarse enough that
	// a fast local run would measure as a zero duration - which the
	// certificate parser rightly rejects as an unpopulated report.
	startedMono := time.Now()
	started := startedMono.UTC()
	rawFindings, reqErrs := templates.Run(context.Background(), target, gate, []templates.Template{tmpl})
	if rawFindings == nil {
		rawFindings = []scanner.Vulnerability{}
	}

	result := TemplatesRunResult{
		OK:        true,
		Target:    target,
		Template:  tmpl.ID,
		Templates: 1,
		Found:     len(rawFindings),
		Findings:  rawFindings,
		StartedAt: started,
		Duration:  positiveDuration(time.Since(startedMono)),
	}
	for _, e := range reqErrs {
		result.Errors = append(result.Errors, e.Error())
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
