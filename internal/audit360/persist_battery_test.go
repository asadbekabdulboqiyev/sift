package audit360

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

// normStatus strips the monotonic clock and sub-millisecond precision so a
// JSON round-trip can be compared with DeepEqual.
func normStatus(st *JobStatus) {
	st.StartedAt = st.StartedAt.UTC().Truncate(time.Millisecond)
	st.UpdatedAt = st.UpdatedAt.UTC().Truncate(time.Millisecond)
	if !st.FinishedAt.IsZero() {
		st.FinishedAt = st.FinishedAt.UTC().Truncate(time.Millisecond)
	}
}

// TestJobStoreBattery pins 100 save/load round trips: every field of a
// terminal job survives, the file is private, and a reload finds it.
func TestJobStoreBattery(t *testing.T) {
	states := []string{"completed", "failed"}
	sevs := []string{"critical", "high", "medium", "low", "info"}
	for i := 0; i < 100; i++ {
		t.Run(fmt.Sprintf("store-%03d", i), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(i)))
			base := time.Date(2026, 12, 7, 10, i, 30, 0, time.UTC)
			st := &JobStatus{
				JobID:        fmt.Sprintf("job-%03d-abc", i),
				TargetURL:    fmt.Sprintf("http://127.0.0.1:%d/", 8000+i),
				State:        states[rng.Intn(len(states))],
				StartedAt:    base,
				UpdatedAt:    base.Add(time.Duration(i) * time.Second),
				FinishedAt:   base.Add(time.Duration(i+1) * time.Second),
				CurrentStage: "",
				ProgressPct:  rng.Intn(101),
			}
			for k := 0; k <= rng.Intn(3); k++ {
				st.Stages = append(st.Stages, StageProgress{
					ID: defaultStages()[k].ID, Label: defaultStages()[k].Label,
					Status: StatusCompleted, Detail: fmt.Sprintf("stage %d", k),
				})
			}
			if rng.Intn(2) == 0 {
				st.Error = "boom"
			}
			if rng.Intn(2) == 0 {
				st.Report = &Audit360Report{
					ResilienceScore: rng.Intn(101),
					RiskLevel:       "Moderate Risk",
					TargetURL:       st.TargetURL,
					CertificateID:   fmt.Sprintf("cert-%d", i),
					Timestamp:       base.Format(time.RFC3339),
					Findings: []Finding{{
						Title:         "SQL injection",
						Severity:      sevs[rng.Intn(len(sevs))],
						ImpactSummary: "Data leak",
					}},
				}
			}
			normStatus(st)

			dir := t.TempDir()
			if err := saveJobStatus(dir, st); err != nil {
				t.Fatalf("save: %v", err)
			}
			fi, err := os.Stat(filepath.Join(dir, jobFileName(st.JobID)))
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			// Windows ACLs have no owner-only bit: Go reports 0666 there no
			// matter what mode was requested, so the 0600 assertion is
			// POSIX-only.
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
			}
			loaded := loadJobStatuses(dir, maxStoredJobs)
			if len(loaded) != 1 {
				t.Fatalf("loaded %d jobs, want 1", len(loaded))
			}
			if !reflect.DeepEqual(loaded[0], st) {
				t.Fatalf("round trip changed the job:\n got %+v\nwant %+v", loaded[0], st)
			}
		})
	}
}

// TestJobStoreSkipsCorruptFiles pins that one bad file never takes down the
// history.
func TestJobStoreSkipsCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty.json"), []byte(`{"job_id":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	good := &JobStatus{JobID: "good", State: "completed", StartedAt: time.Now().UTC()}
	normStatus(good)
	if err := saveJobStatus(dir, good); err != nil {
		t.Fatal(err)
	}
	loaded := loadJobStatuses(dir, maxStoredJobs)
	if len(loaded) != 1 || loaded[0].JobID != "good" {
		t.Fatalf("loaded = %+v, want only the good job", loaded)
	}
}

// TestJobStoreCapsNewest pins that the on-disk history is bounded and that the
// cap keeps the newest entries.
func TestJobStoreCapsNewest(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < maxStoredJobs+5; i++ {
		st := &JobStatus{JobID: fmt.Sprintf("cap-%02d", i), State: "completed", StartedAt: base.Add(time.Duration(i) * time.Minute)}
		normStatus(st)
		if err := saveJobStatus(dir, st); err != nil {
			t.Fatal(err)
		}
	}
	loaded := loadJobStatuses(dir, maxStoredJobs)
	if len(loaded) != maxStoredJobs {
		t.Fatalf("loaded %d jobs, want %d", len(loaded), maxStoredJobs)
	}
	if loaded[0].JobID != fmt.Sprintf("cap-%02d", maxStoredJobs+4) {
		t.Fatalf("newest = %q, want cap-%02d", loaded[0].JobID, maxStoredJobs+4)
	}
}

// TestManagerStoreDirRestoresCompleted runs one passive audit, then checks a
// fresh manager restores it from disk with its sealed report.
func TestManagerStoreDirRestoresCompleted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "jobs")
	m := NewManagerWithSignerKey(filepath.Join(t.TempDir(), "key.pem"))
	if err := m.SetStoreDir(dir); err != nil {
		t.Fatalf("SetStoreDir: %v", err)
	}
	id, err := m.Start(context.Background(), srv.URL, 5*time.Second, "", ModePassive)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(40 * time.Second)
	for {
		st, ok := m.Get(id)
		if !ok {
			t.Fatalf("job %s disappeared", id)
		}
		if st.State == "completed" || st.State == "failed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not finish: %q", st.State)
		}
		time.Sleep(20 * time.Millisecond)
	}

	m2 := NewManager()
	if err := m2.SetStoreDir(dir); err != nil {
		t.Fatalf("second SetStoreDir: %v", err)
	}
	st, ok := m2.Get(id)
	if !ok {
		t.Fatal("completed job was not restored")
	}
	if st.State != "completed" || st.Report == nil || st.Report.CertificateID == "" {
		t.Fatalf("restored job = %+v, want a completed sealed report", st)
	}
}

// TestManagerStoreDirMarksInterruptedRunning pins honesty across a restart: a
// job stored as running cannot resume, so it comes back as failed with a
// reason.
func TestManagerStoreDirMarksInterruptedRunning(t *testing.T) {
	dir := t.TempDir()
	st := &JobStatus{
		JobID: "interrupted", State: "running", StartedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(), CurrentStage: StageLoad,
	}
	normStatus(st)
	if err := saveJobStatus(dir, st); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	if err := m.SetStoreDir(dir); err != nil {
		t.Fatalf("SetStoreDir: %v", err)
	}
	got, ok := m.Get("interrupted")
	if !ok {
		t.Fatal("job was not restored")
	}
	if got.State != "failed" || got.CurrentStage != "" || got.Error == "" {
		t.Fatalf("restored = %+v, want failed with a reason", got)
	}
}

// TestRemoveStoredJob pins eviction cleanup, including a missing file.
func TestRemoveStoredJob(t *testing.T) {
	dir := t.TempDir()
	st := &JobStatus{JobID: "bye", State: "completed", StartedAt: time.Now().UTC()}
	normStatus(st)
	if err := saveJobStatus(dir, st); err != nil {
		t.Fatal(err)
	}
	removeStoredJob(dir, "bye")
	if _, err := os.Stat(filepath.Join(dir, jobFileName("bye"))); !os.IsNotExist(err) {
		t.Fatalf("file still present: %v", err)
	}
	removeStoredJob(dir, "missing") // must not panic
	removeStoredJob("", "anything")
}
