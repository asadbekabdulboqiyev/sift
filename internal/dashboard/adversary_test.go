package dashboard

// Tests for the live adversary-emulation API. Each test gets an isolated
// SIFT_HOME (policy + audit trail) through the pentest test helpers, and a
// real httptest target so authorization and the controlled transport are
// exercised end to end without touching the network.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/asadbekabdulboqiyev/sift/internal/adversary"
)

type adversaryStatusResponse struct {
	ID     string               `json:"id"`
	Target string               `json:"target"`
	Status string               `json:"status"`
	Error  string               `json:"error"`
	Done   bool                 `json:"done"`
	After  int                  `json:"after"`
	Events []adversaryLiveEvent `json:"events"`
	Report *adversary.Report    `json:"report"`
}

// adversaryTestEnv builds a server whose policy authorizes one ticket for
// 127.0.0.1, plus a local target that serves the paths the engine probes.
func adversaryTestEnv(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	s := owaspTestServer(t)
	writeDashboardPolicy(t, "127.0.0.1", "TICKET-1")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account":{"iban":"DE00","balance":100},"user_id":"a"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/admin">admin</a></body></html>`))
	}))
	t.Cleanup(target.Close)
	return s, target
}

func adversaryStart(t *testing.T, s *Server, body, origin string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/adversary/start", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	s.handleAdversaryStart(rec, req)
	return rec
}

func adversaryStatusRaw(t *testing.T, s *Server, id string, after int) *httptest.ResponseRecorder {
	t.Helper()
	path := "/api/adversary/status?id=" + id + "&after=" + strconv.Itoa(after)
	rec := httptest.NewRecorder()
	s.handleAdversaryStatus(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func adversaryPoll(t *testing.T, s *Server, id string, after int) adversaryStatusResponse {
	t.Helper()
	rec := adversaryStatusRaw(t, s, id, after)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	var st adversaryStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v\nbody: %s", err, rec.Body.String())
	}
	return st
}

// adversaryRunToCompletion polls with the sequence cursor and accumulates the
// full event history, so tests can later prove no event was replayed twice.
func adversaryRunToCompletion(t *testing.T, s *Server, id string) (adversaryStatusResponse, []adversaryLiveEvent) {
	t.Helper()
	after := 0
	var all []adversaryLiveEvent
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := adversaryPoll(t, s, id, after)
		all = append(all, st.Events...)
		after = st.After
		if st.Done {
			return st, all
		}
		if time.Now().After(deadline) {
			t.Fatalf("adversary job %s never finished", id)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestAdversaryStartAuthorization(t *testing.T) {
	s, target := adversaryTestEnv(t)

	rec := adversaryStart(t, s, fmt.Sprintf(`{"target":%q}`, target.URL), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("start without ticket = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	var deny owaspDeny
	if err := json.Unmarshal(rec.Body.Bytes(), &deny); err != nil {
		t.Fatalf("decode deny: %v (body %s)", err, rec.Body.String())
	}
	if !deny.Denied || deny.OK || deny.Reason == "" {
		t.Fatalf("deny body = %+v, want denied=true, ok=false, reason set", deny)
	}

	rec = adversaryStart(t, s, fmt.Sprintf(`{"target":%q,"authorized":"TICKET-1"}`, target.URL), "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start with ticket = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	var started struct {
		JobID  string `json:"job_id"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v (body %s)", err, rec.Body.String())
	}
	if started.JobID == "" || started.Target != target.URL {
		t.Fatalf("start response = %+v, want job_id and target %q", started, target.URL)
	}
	adversaryRunToCompletion(t, s, started.JobID) // release the semaphore before test end
}

func TestAdversaryLiveJobEndToEnd(t *testing.T) {
	s, target := adversaryTestEnv(t)
	rec := adversaryStart(t, s, fmt.Sprintf(`{"target":%q,"authorized":"TICKET-1","persona":"banking-insider"}`, target.URL), "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	var started struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil || started.JobID == "" {
		t.Fatalf("decode start: %v (body %s)", err, rec.Body.String())
	}

	st, events := adversaryRunToCompletion(t, s, started.JobID)
	if !st.Done || st.Status != "done" || st.Error != "" {
		t.Fatalf("final status = %+v, want done with no error", st)
	}
	if st.Report == nil {
		t.Fatal("finished job carried no report")
	}
	if len(st.Report.Steps) == 0 {
		t.Fatal("report has no steps")
	}
	if st.Report.Target != target.URL || st.Report.Persona != adversary.PersonaBankingInsider {
		t.Fatalf("report target/persona = %q/%q, want %q/banking-insider",
			st.Report.Target, st.Report.Persona, target.URL)
	}
	if len(events) == 0 {
		t.Fatal("no stage/report events")
	}
	sawRunning, sawReport := false, false
	for _, ev := range events {
		if ev.Type == "stage" && ev.Status == "running" {
			sawRunning = true
		}
		if ev.Type == "report" && ev.Status == "done" {
			sawReport = true
		}
	}
	if !sawRunning || !sawReport {
		t.Fatalf("events missing running/report event: running=%v report=%v (%v)", sawRunning, sawReport, events)
	}
}

func TestAdversarySequenceReplay(t *testing.T) {
	s, target := adversaryTestEnv(t)
	rec := adversaryStart(t, s, fmt.Sprintf(`{"target":%q,"authorized":"TICKET-1"}`, target.URL), "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	var started struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}

	st, events := adversaryRunToCompletion(t, s, started.JobID)
	last := 0
	for _, ev := range events {
		if ev.Seq <= last {
			t.Fatalf("event seq %d repeated after %d", ev.Seq, last)
		}
		last = ev.Seq
	}
	if st.After != last {
		t.Fatalf("status after = %d, want newest seq %d", st.After, last)
	}
	if replay := adversaryPoll(t, s, started.JobID, st.After); len(replay.Events) != 0 {
		t.Fatalf("after=%d replayed %d events: %v", st.After, len(replay.Events), replay.Events)
	}
	full := adversaryPoll(t, s, started.JobID, 0)
	if len(full.Events) != len(events) {
		t.Fatalf("after=0 returned %d events, want %d", len(full.Events), len(events))
	}
}

func TestAdversaryRingBufferCap(t *testing.T) {
	job := adversaryManager().create("https://example.com")
	for i := 0; i < adversaryLiveRingCap+50; i++ {
		job.publish(adversaryLiveEvent{Type: "stage", Name: "x", Status: "done"})
	}
	events, seq, _, done, _, _ := job.snapshot(0)
	if done || len(events) != adversaryLiveRingCap || seq != adversaryLiveRingCap+50 {
		t.Fatalf("ring snapshot: done=%v events=%d seq=%d, want false/%d/%d",
			done, len(events), seq, adversaryLiveRingCap, adversaryLiveRingCap+50)
	}
	if want := seq - adversaryLiveRingCap + 1; events[0].Seq != want {
		t.Fatalf("oldest retained seq = %d, want %d", events[0].Seq, want)
	}
}

func TestAdversaryUnknownJob(t *testing.T) {
	s := owaspTestServer(t)
	rec := httptest.NewRecorder()
	s.handleAdversaryStatus(rec, httptest.NewRequest(http.MethodGet, "/api/adversary/status?id=adv-nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown job = %d, want 404 (body %s)", rec.Code, rec.Body.String())
	}
}

func TestAdversaryAuthHeadersNeverEchoed(t *testing.T) {
	s, target := adversaryTestEnv(t)
	const secretA = "AUTH_A_SUPER_SECRET_9f31c2"
	const secretB = "AUTH_B_SUPER_SECRET_77bd10"
	body := fmt.Sprintf(
		`{"target":%q,"authorized":"TICKET-1","authA":{"Authorization":"Bearer %s","X-A-Key":%q},"authB":{"Authorization":"Bearer %s"}}`,
		target.URL, secretA, secretA, secretB)

	rec := adversaryStart(t, s, body, "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{secretA, secretB} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("start response echoed auth value %q", secret)
		}
	}
	var started struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}
	st, _ := adversaryRunToCompletion(t, s, started.JobID)
	if !st.Done || st.Status != "done" {
		t.Fatalf("job status = %s done=%v, want done", st.Status, st.Done)
	}

	// Replay the complete feed: neither an event nor the sealed report may
	// carry the caller's credential values.
	full := adversaryStatusRaw(t, s, started.JobID, 0)
	if full.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", full.Code)
	}
	for _, secret := range []string{secretA, secretB} {
		if strings.Contains(full.Body.String(), secret) {
			t.Fatalf("status response echoed auth value %q: %s", secret, full.Body.String())
		}
	}
}

func TestAdversaryMethodAndOrigin(t *testing.T) {
	s, target := adversaryTestEnv(t)
	body := fmt.Sprintf(`{"target":%q,"authorized":"TICKET-1"}`, target.URL)

	rec := httptest.NewRecorder()
	s.handleAdversaryStart(rec, httptest.NewRequest(http.MethodGet, "/api/adversary/start", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET start = %d Allow=%q, want 405 Allow=POST", rec.Code, rec.Header().Get("Allow"))
	}

	rec = adversaryStart(t, s, body, "http://evil.example")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cross-origin") {
		t.Fatalf("foreign-origin POST = %d %s, want 403 cross-origin", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.handleAdversaryStatus(rec, httptest.NewRequest(http.MethodPost, "/api/adversary/status", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST status = %d Allow=%q, want 405 Allow=GET", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestAdversaryUnknownPersona(t *testing.T) {
	s, target := adversaryTestEnv(t)
	rec := adversaryStart(t, s, fmt.Sprintf(`{"target":%q,"authorized":"TICKET-1","persona":"super-hacker"}`, target.URL), "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown persona") {
		t.Fatalf("unknown persona = %d %s, want 400", rec.Code, rec.Body.String())
	}
}
