package dashboard

// adversary.go — live adversary-emulation jobs for the Bank Command Center.
//
// The emulation engine itself lives in internal/adversary and is unchanged.
// This file exposes it as one-click background job over the same safety path
// the pentest War Room uses:
//
//	POST /api/adversary/start   -> 202 {job_id, target}
//	GET  /api/adversary/status?id=<job>&after=<seq>
//
// The browser never gets to approve a state-changing probe: AllowStateProbes is
// hard-wired false and Production is hard-wired true, so the engine's own
// mutation policy blocks POST/PUT canaries even before the Guard sees them.
// AuthA/AuthB are copied into the engine config and never logged or echoed:
// neither the event feed nor the sealed report contains header values.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/adversary"
	"github.com/asadbekabdulboqiyev/sift/internal/app"
	"github.com/asadbekabdulboqiyev/sift/internal/authz"
	"github.com/asadbekabdulboqiyev/sift/internal/guard"
)

const (
	// adversaryLiveRingCap bounds the retained event history per job. A missed
	// poll replays from this ring by sequence, exactly like pentest live jobs.
	adversaryLiveRingCap = 300
	// adversaryMaxJobs bounds the in-memory registry. Finished jobs are evicted
	// oldest-first; a running job is never evicted out from under its goroutine.
	adversaryMaxJobs = 8
	// adversaryRunTimeout is the hard upper bound on one emulation.
	adversaryRunTimeout = 2 * time.Minute
)

// adversaryLiveEvent is one progress/report update in a live emulation job.
// name is set for stage events; report events carry only status and detail.
type adversaryLiveEvent struct {
	Seq    int    `json:"seq"`
	Type   string `json:"type"` // "stage" | "report"
	Name   string `json:"name,omitempty"`
	Status string `json:"status"` // running | done | error
	Detail string `json:"detail,omitempty"`
}

type adversaryJob struct {
	id        string
	target    string
	startedAt time.Time
	// seqNo is manager-local creation order. Eviction compares this, not
	// wall-clock time, which can tie at coarse resolutions.
	seqNo uint64

	mu      sync.Mutex
	started bool
	seq     int
	events  []adversaryLiveEvent
	done    bool
	errMsg  string
	report  *adversary.Report
}

func (j *adversaryJob) begin() {
	j.mu.Lock()
	j.started = true
	j.mu.Unlock()
	j.publish(adversaryLiveEvent{Type: "stage", Name: "emulation", Status: "running", Detail: "adversary chain started"})
}

func (j *adversaryJob) publish(ev adversaryLiveEvent) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	ev.Seq = j.seq
	j.events = append(j.events, ev)
	if len(j.events) > adversaryLiveRingCap {
		j.events = append(j.events[:0:0], j.events[len(j.events)-adversaryLiveRingCap:]...)
	}
}

func (j *adversaryJob) finish(report *adversary.Report, errMsg string) {
	j.mu.Lock()
	j.done = true
	j.errMsg = errMsg
	j.report = report
	j.mu.Unlock()
}

// snapshot returns the events after the given cursor plus terminal state. The
// event slice is a copy; report is immutable once done is true.
func (j *adversaryJob) snapshot(after int) (events []adversaryLiveEvent, seq int, started, done bool, errMsg string, report *adversary.Report) {
	j.mu.Lock()
	defer j.mu.Unlock()
	events = make([]adversaryLiveEvent, 0)
	for _, ev := range j.events {
		if ev.Seq > after {
			events = append(events, ev)
		}
	}
	return events, j.seq, j.started, j.done, j.errMsg, j.report
}

// failAdversaryJob records a terminal failure in both feeds: the stage that
// failed and the report event the UI waits for.
func failAdversaryJob(j *adversaryJob, msg string) {
	j.publish(adversaryLiveEvent{Type: "stage", Name: "emulation", Status: "error", Detail: msg})
	j.publish(adversaryLiveEvent{Type: "report", Status: "error", Detail: msg})
	j.finish(nil, msg)
}

// The registry is process-wide: Server has no spare field for a second job
// manager, and jobs are purely in-memory UI state (no SIFT_HOME persistence).
// The manager owns its own lock, so this guard only protects lazy creation.
var adversaryLiveState struct {
	sync.Mutex
	mgr *adversaryLiveManager
}

type adversaryLiveManager struct {
	mu      sync.Mutex
	jobs    map[string]*adversaryJob
	nextSeq uint64
}

func adversaryManager() *adversaryLiveManager {
	adversaryLiveState.Lock()
	defer adversaryLiveState.Unlock()
	if adversaryLiveState.mgr == nil {
		adversaryLiveState.mgr = &adversaryLiveManager{jobs: make(map[string]*adversaryJob)}
	}
	return adversaryLiveState.mgr
}

func (m *adversaryLiveManager) create(target string) *adversaryJob {
	j := &adversaryJob{id: newAdversaryJobID(), target: target, startedAt: time.Now()}
	m.mu.Lock()
	m.nextSeq++
	j.seqNo = m.nextSeq
	m.jobs[j.id] = j
	for len(m.jobs) > adversaryMaxJobs {
		var oldest *adversaryJob
		for _, o := range m.jobs {
			if o == j {
				continue // never evict the job just created
			}
			o.mu.Lock()
			finished := o.done
			o.mu.Unlock()
			if finished && (oldest == nil || o.seqNo < oldest.seqNo) {
				oldest = o
			}
		}
		if oldest == nil {
			break // everything still running; allow temporary overflow
		}
		delete(m.jobs, oldest.id)
	}
	m.mu.Unlock()
	return j
}

func (m *adversaryLiveManager) get(id string) *adversaryJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jobs[id]
}

func newAdversaryJobID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "adv-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("adv-%d", time.Now().UnixNano())
}

// adversaryStartRequest is the POST body. Unknown fields are rejected, as in
// the pentest handler, so a typo fails loudly instead of silently defaulting.
type adversaryStartRequest struct {
	Target     string            `json:"target"`
	Authorized string            `json:"authorized,omitempty"`
	Persona    string            `json:"persona,omitempty"`
	AuthA      map[string]string `json:"authA,omitempty"`
	AuthB      map[string]string `json:"authB,omitempty"`
}

// copyAdversaryHeaders detaches caller-owned maps before the goroutine starts.
// Values are copied but never logged, audited or placed in an event.
func copyAdversaryHeaders(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// handleAdversaryStart validates and authorizes exactly like the pentest
// scan, then runs the emulation in the background behind the same single-scan
// semaphore (released when the job finishes).
func (s *Server) handleAdversaryStart(w http.ResponseWriter, r *http.Request) {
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
	release := func() { <-s.owaspSem }

	r.Body = http.MaxBytesReader(w, r.Body, pentestMaxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req adversaryStartRequest
	if err := dec.Decode(&req); err != nil {
		release()
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	parsed, err := owaspValidateTarget(req.Target)
	if err != nil {
		release()
		owaspWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	target := parsed.String()

	persona := adversary.Persona(req.Persona)
	if persona == "" {
		persona = adversary.PersonaExternalAPT
	}
	switch persona {
	case adversary.PersonaExternalAPT, adversary.PersonaBankingInsider:
	default:
		release()
		owaspWriteError(w, http.StatusBadRequest,
			fmt.Sprintf("unknown persona %q (valid: %s, %s)", req.Persona,
				adversary.PersonaExternalAPT, adversary.PersonaBankingInsider))
		return
	}

	// Same authorization decision and audit trail as the pentest handler.
	// A refusal never reaches the engine, the Gate or the dialer.
	decision, err := pentestGate(target, req.Authorized)
	if err != nil {
		release()
		code, msg := gateHTTPError(err)
		owaspWriteError(w, code, msg)
		return
	}
	auditErr := pentestAudit(authz.Entry{
		Action:  authz.OpPentest.String(),
		Targets: []string{target},
		Actor:   auditActor(r.Context()),
		IPs:     decision.IPs,
		Class:   decision.Class,
		Allowed: decision.Allowed,
		Rule:    decision.Rule,
		Reason:  decision.Reason + "; scope=target-host",
		Argv:    []string{"Sift dashboard", "POST /api/adversary/start"},
	})
	if !decision.Allowed {
		release()
		reason := decision.Reason
		if auditErr != nil {
			reason += " (audit log unavailable: " + auditErr.Error() + ")"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]any{
			"ok":     false,
			"denied": true,
			"reason": reason,
		})
		return
	}
	if auditErr != nil {
		release()
		owaspWriteError(w, http.StatusInternalServerError,
			"cannot record the authorization decision: "+auditErr.Error())
		return
	}

	// The pentest Guard is the controlled transport: its client dials only
	// through authz.DialControl(decision.ClassValue) and every hop passes
	// through scope/rate/budget checks via guardRoundTripper. The adversary
	// engine clones this client and refuses redirects itself.
	gate, err := app.NewScanGuard(
		app.ScanScope(false, nil, owaspScopeHost(parsed)),
		false, false, false,
		pentestDefaultRate, pentestDefaultBudget,
		time.Duration(pentestMaxTimeout)*time.Second,
		decision.ClassValue,
	)
	if err != nil {
		release()
		owaspWriteError(w, http.StatusBadRequest, "invalid probe policy: "+err.Error())
		return
	}
	client := &http.Client{
		Timeout:   time.Duration(pentestMaxTimeout) * time.Second,
		Transport: &guardRoundTripper{g: gate},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	cfg := adversary.Config{
		Target:           target,
		Persona:          persona,
		AuthA:            copyAdversaryHeaders(req.AuthA),
		AuthB:            copyAdversaryHeaders(req.AuthB),
		AllowStateProbes: false, // a browser can never approve state changes
		Production:       true,
		Client:           client,
		Circuit:          guard.CurrentCircuit(),
		// MaxSteps stays at zero so the engine applies its default bound.
	}

	job := adversaryManager().create(target)
	runCtx, cancel := context.WithTimeout(context.Background(), adversaryRunTimeout)
	go func() {
		defer release()
		defer cancel()
		defer func() {
			if rec := recover(); rec != nil {
				failAdversaryJob(job, fmt.Sprintf("internal error: %v", rec))
			}
		}()

		job.begin()
		rep, err := adversary.Run(runCtx, cfg)
		if err != nil {
			failAdversaryJob(job, err.Error())
			return
		}
		for _, st := range rep.Steps {
			status := "done"
			detail := fmt.Sprintf("HTTP %d", st.Status)
			if st.Proof != nil && st.Proof.Response != "" {
				detail = st.Proof.Response
			}
			if st.Blocked != "" {
				status = "error"
				detail = st.Blocked
			}
			job.publish(adversaryLiveEvent{
				Type: "stage", Name: st.Name, Status: status, Detail: detail,
			})
		}
		job.publish(adversaryLiveEvent{
			Type:   "report",
			Status: "done",
			Detail: fmt.Sprintf("%d step(s), %d finding(s); stopped: %s",
				len(rep.Steps), len(rep.Findings), rep.Stopped),
		})
		job.finish(rep, "")
	}()

	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]any{"job_id": job.id, "target": job.target})
}

// handleAdversaryStatus serves the polling feed: events after the given
// sequence, the terminal state and (once finished) the emulation report.
func (s *Server) handleAdversaryStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		owaspWriteError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		id = r.URL.Query().Get("job_id")
	}
	job := adversaryManager().get(id)
	if job == nil {
		owaspWriteError(w, http.StatusNotFound, "unknown adversary job")
		return
	}
	after := 0
	if raw := r.URL.Query().Get("after"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			after = n
		}
	}
	events, seq, started, done, errMsg, report := job.snapshot(after)
	status := "running"
	switch {
	case done && errMsg == "":
		status = "done"
	case done:
		status = "error"
	case !started:
		status = "queued"
	}
	resp := map[string]any{
		"id":     job.id,
		"target": job.target,
		"status": status,
		"error":  errMsg,
		"done":   done,
		"after":  seq,
		"events": events,
	}
	if report != nil {
		resp["report"] = report
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, resp)
}
